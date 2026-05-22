"""SSH user authentication with syslog on failure."""

from __future__ import annotations

from twisted.conch.ssh import userauth
from twisted.cred.error import UnauthorizedLogin
from twisted.python.failure import Failure

from ssh_proxy.audit import log_failed_login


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
    """Log failed login attempts to syslog before sending SSH auth failure."""

    def _ebBadAuth(self, reason: Failure):
        if self.method != b"none" and reason.check(UnauthorizedLogin):
            host, port = _peer_address(self.transport)
            username = self.user.decode("utf-8", errors="replace")
            method = self.method.decode("utf-8", errors="replace")
            log_failed_login(
                username,
                host,
                port,
                method,
                reason.getErrorMessage(),
            )
        return super()._ebBadAuth(reason)
