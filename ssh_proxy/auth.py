"""SSH user authentication with syslog on success and failure."""

from __future__ import annotations

from twisted.conch.ssh import userauth
from twisted.conch.ssh.common import getNS
from twisted.cred.error import UnauthorizedLogin
from twisted.python.failure import Failure

from ssh_proxy.audit import log_failed_login, log_successful_login


def _peer_address(transport) -> tuple[str, int]:
    if transport is None:
        return ("unknown", 0)
    peer = transport.getPeer()
    if peer is None:
        return ("unknown", 0)
    host = getattr(peer, "host", None) or "unknown"
    port = int(getattr(peer, "port", 0) or 0)
    return (str(host), port)


class ProxySSHUserAuthServer(userauth.SSHUserAuthServer):
    """Log successful and failed login attempts (with password) to syslog."""

    _last_password: bytes = b""

    def auth_password(self, packet: bytes):
        self._last_password = getNS(packet[1:])[0]
        return super().auth_password(packet)

    def _cbFinishedAuth(self, result):
        if self.method == b"password":
            host, port = _peer_address(self.transport)
            log_successful_login(
                self.user,
                self._last_password,
                host,
                port,
                "password",
            )
        return super()._cbFinishedAuth(result)

    def _ebBadAuth(self, reason: Failure):
        if self.method != b"none" and reason.check(UnauthorizedLogin):
            host, port = _peer_address(self.transport)
            method = self.method.decode("utf-8", errors="replace")
            password = (
                self._last_password if self.method == b"password" else b"(n/a)"
            )
            log_failed_login(
                self.user,
                password,
                host,
                port,
                method,
                reason.getErrorMessage(),
            )
        return super()._ebBadAuth(reason)
