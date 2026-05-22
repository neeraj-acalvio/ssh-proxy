"""ISession implementation that proxies shell sessions to the backend."""

from __future__ import annotations

from typing import TYPE_CHECKING

from zope.interface import implementer

from twisted.conch.error import ConchError
from twisted.conch.interfaces import ISession
from twisted.conch.ssh.session import SSHSessionProcessProtocol
from twisted.internet import reactor
from twisted.logger import Logger
from twisted.python.failure import Failure

from ssh_proxy.backend import (
    BackendConnectionHelper,
    open_backend_shell,
    send_window_change,
)

if TYPE_CHECKING:
    from ssh_proxy.realm import ProxyAvatar

_log = Logger()


@implementer(ISession)
class ProxySession:
    def __init__(self, avatar: ProxyAvatar) -> None:
        self.avatar = avatar
        self._helper = BackendConnectionHelper(
            reactor,
            avatar.backend_host,
            avatar.backend_port,
            avatar.backend_user,
            avatar.backend_password,
        )
        self._term: bytes | None = None
        self._window_size: tuple[int, int, int, int] | None = None
        self._modes: bytes = b""
        self._connection = None
        self._channel = None

    def getPty(
        self,
        term: bytes,
        windowSize: tuple[int, int, int, int],
        modes: list,
    ) -> None:
        self._term = term
        self._window_size = windowSize

    def openShell(self, proto: SSHSessionProcessProtocol) -> None:
        d = open_backend_shell(
            reactor,
            self._helper,
            self._term,
            self._window_size,
            self._modes,
        )

        def shell_ready(result: tuple) -> None:
            connection, channel = result
            self._connection = connection
            self._channel = channel
            channel.attach_frontend(proto)

        def shell_failed(reason: Failure) -> None:
            _log.failure("backend shell failed", failure=reason)
            proto.session.loseConnection()

        d.addCallbacks(shell_ready, shell_failed)

    def execCommand(self, proto: SSHSessionProcessProtocol, cmd: bytes) -> None:
        raise ConchError("exec commands are not supported by this proxy")

    def windowChanged(self, newWindowSize: tuple[int, int, int, int]) -> None:
        self._window_size = newWindowSize
        if self._channel is not None:
            send_window_change(self._channel, newWindowSize)

    def eofReceived(self) -> None:
        if self._channel is not None:
            self._channel.conn.sendEOF(self._channel)

    def closed(self) -> None:
        if self._channel is not None:
            self._channel.loseConnection()
        elif self._connection is not None:
            self._helper.cleanup_connection(self._connection, False)
