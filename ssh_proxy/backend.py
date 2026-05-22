"""SSH client connection to the backend OpenSSH server."""

from __future__ import annotations

import signal
from struct import unpack
from typing import TYPE_CHECKING

from twisted.conch.endpoints import AuthenticationFailed
from twisted.conch.ssh.channel import SSHChannel
from twisted.conch.ssh.common import getNS
from twisted.conch.ssh.connection import SSHConnection
from twisted.conch.ssh.session import packRequest_pty_req, packRequest_window_change
from twisted.conch.ssh.transport import SSHClientTransport
from twisted.conch.ssh.userauth import SSHUserAuthClient
from twisted.internet.defer import CancelledError, Deferred, succeed
from twisted.internet.endpoints import TCP4ClientEndpoint, connectProtocol
from twisted.internet.error import ConnectionDone, ProcessTerminated
from twisted.internet.interfaces import IReactorTCP, ITCPTransport
from twisted.logger import Logger
from twisted.python.compat import nativeString
from twisted.python.failure import Failure

if TYPE_CHECKING:
    from twisted.internet.protocol import ProcessProtocol

_log = Logger()


class _ConnectionReady(SSHConnection):
    def __init__(self, ready: Deferred[SSHConnection]) -> None:
        SSHConnection.__init__(self)
        self._ready = ready

    def serviceStarted(self) -> None:
        self._ready.callback(self)
        del self._ready


class _BackendUserAuth(SSHUserAuthClient):
    password: bytes | None = None

    def getPublicKey(self):
        return None

    def getPassword(self):
        if self.password is None:
            return
        return succeed(self.password)


class _BackendTransport(SSHClientTransport):
    _userauth: _BackendUserAuth | None = None

    def __init__(self, helper: BackendConnectionHelper) -> None:
        def cancel_ready(d: Deferred[object]) -> None:
            transport = ITCPTransport(self.transport, None)
            if transport is not None:
                transport.abortConnection()

        self.connectionReady: Deferred[SSHConnection] = Deferred(cancel_ready)

        def ready_fired(result: object) -> object:
            self.connectionReady = None
            return result

        self.connectionReady.addBoth(ready_fired)
        self._helper = helper

    def verifyHostKey(self, hostKey, fingerprint):
        return succeed(True)

    def connectionSecure(self) -> None:
        command = _ConnectionReady(self.connectionReady)
        self._userauth = _BackendUserAuth(self._helper.username, command)
        self._userauth.password = self._helper.password
        self.requestService(self._userauth)

    def connectionLost(self, reason=None) -> None:
        if self.connectionReady is not None:
            if self._userauth is None:
                err = Failure(ConnectionDone("connection lost"))
            else:
                err = Failure(
                    AuthenticationFailed("connection lost while authenticating")
                )
            self.connectionReady.errback(err)
        SSHClientTransport.connectionLost(self, reason)


class BackendConnectionHelper:
    def __init__(
        self,
        reactor: IReactorTCP,
        hostname: bytes,
        port: int,
        username: bytes,
        password: bytes,
    ) -> None:
        self.reactor = reactor
        self.hostname = hostname
        self.port = port
        self.username = username
        self.password = password

    def secure_connection(self) -> Deferred[SSHConnection]:
        protocol = _BackendTransport(self)
        ready = protocol.connectionReady
        endpoint = TCP4ClientEndpoint(
            self.reactor, nativeString(self.hostname), self.port
        )
        d = connectProtocol(endpoint, protocol)
        d.addCallback(lambda _ignored: ready)
        return d

    def cleanup_connection(
        self, connection: SSHConnection, immediate: bool
    ) -> None:
        if immediate:
            connection.transport.transport.abortConnection()
        else:
            connection.transport.loseConnection()


class ShellBackendChannel(SSHChannel):
    name = b"session"

    def __init__(
        self,
        helper: BackendConnectionHelper,
        shell_connected: Deferred[None],
        term: bytes | None,
        window_size: tuple[int, int, int, int] | None,
        modes: bytes,
    ) -> None:
        SSHChannel.__init__(self)
        self._helper = helper
        self._shell_connected = shell_connected
        self._term = term
        self._window_size = window_size
        self._modes = modes
        self._frontend_proto: ProcessProtocol | None = None
        self._reason: Failure | None = None
        self._exit_notified = False

    def openFailed(self, reason: Failure) -> None:
        self._shell_connected.errback(reason)

    def channelOpen(self, ignored: bytes) -> None:
        if self._term is not None and self._window_size is not None:
            pty_data = packRequest_pty_req(self._term, self._window_size, self._modes)
            d = self.conn.sendRequest(self, b"pty-req", pty_data, wantReply=True)
            d.addCallbacks(self._open_shell, self._shell_failed)
        else:
            self._open_shell(None)

    def _shell_failed(self, reason: Failure) -> None:
        self._shell_connected.errback(reason)

    def _open_shell(self, ignored: object) -> None:
        d = self.conn.sendRequest(self, b"shell", b"", wantReply=True)
        d.addCallbacks(self._shell_ready, self._shell_failed)

    def _shell_ready(self, ignored: object) -> None:
        self._shell_connected.callback(None)

    def attach_frontend(self, proto: ProcessProtocol) -> None:
        self._frontend_proto = proto
        proto.makeConnection(_ShellBridgeTransport(self))

    def dataReceived(self, data: bytes) -> None:
        if self._frontend_proto is not None:
            self._frontend_proto.outReceived(data)

    def request_exit_status(self, data: bytes) -> None:
        (status,) = unpack(">L", data)
        self._reason = Failure(ProcessTerminated(status, None, None))

    def request_exit_signal(self, data: bytes) -> None:
        short_signal, rest = getNS(data)
        signal_name = f"SIG{nativeString(short_signal)}"
        signal_id = getattr(signal, signal_name, -1)
        self._reason = Failure(ProcessTerminated(None, signal_id, None))

    def _notify_frontend_exit(self) -> None:
        """Propagate backend shell exit to the client SSH session."""
        if self._frontend_proto is None or self._exit_notified:
            return
        self._exit_notified = True
        proto = self._frontend_proto
        reason = self._reason or Failure(ProcessTerminated(0, None, None))
        proto.inConnectionLost()
        proto.outConnectionLost()
        proto.errConnectionLost()
        proto.processEnded(reason)

    def closed(self) -> None:
        self._notify_frontend_exit()
        self._helper.cleanup_connection(self.conn, False)
        self._frontend_proto = None


class _ShellBridgeTransport:
    def __init__(self, channel: ShellBackendChannel) -> None:
        self._channel = channel

    def write(self, data: bytes) -> None:
        self._channel.write(data)

    def writeSequence(self, seq) -> None:
        self._channel.write(b"".join(seq))

    def loseConnection(self) -> None:
        self._channel.loseConnection()


def open_backend_shell(
    reactor: IReactorTCP,
    helper: BackendConnectionHelper,
    term: bytes | None,
    window_size: tuple[int, int, int, int] | None,
    modes: bytes = b"",
) -> Deferred[tuple[SSHConnection, ShellBackendChannel]]:
    result: Deferred[tuple[SSHConnection, ShellBackendChannel]] = Deferred()

    def connected(connection: SSHConnection) -> None:
        shell_ready: Deferred[None] = Deferred()

        def disconnect_on_failure(passthrough: Failure) -> Failure:
            immediate = passthrough.check(CancelledError)
            helper.cleanup_connection(connection, immediate)
            return passthrough

        shell_ready.addErrback(disconnect_on_failure)
        channel = ShellBackendChannel(helper, shell_ready, term, window_size, modes)
        connection.openChannel(channel)

        def shell_opened(_: None) -> None:
            result.callback((connection, channel))

        shell_ready.addCallbacks(shell_opened, result.errback)

    helper.secure_connection().addCallbacks(connected, result.errback)
    return result


def send_window_change(
    channel: ShellBackendChannel, window_size: tuple[int, int, int, int]
) -> None:
    channel.conn.sendRequest(
        channel, b"window-change", packRequest_window_change(window_size)
    )
