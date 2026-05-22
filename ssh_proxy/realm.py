"""Portal realm and user avatar for the SSH proxy."""

from __future__ import annotations

from zope.interface import implementer

from twisted.conch.avatar import ConchUser
from twisted.conch.ssh import session
from twisted.cred import portal
from twisted.cred.error import LoginDenied
from twisted.python import components

from ssh_proxy.audit import log_failed_login
from ssh_proxy.session import ProxySession


@implementer(portal.IRealm)
class ProxyRealm:
    """Realm that creates proxy avatars for authenticated users."""

    def __init__(
        self,
        backend_host: bytes,
        backend_port: int,
        backend_user: bytes,
        backend_password: bytes,
    ) -> None:
        self.backend_host = backend_host
        self.backend_port = backend_port
        self.backend_user = backend_user
        self.backend_password = backend_password

    def requestAvatar(
        self,
        avatarId: bytes | tuple[()],
        mind: object,
        *interfaces: portal._InterfaceItself,
    ) -> tuple[portal._InterfaceItself, ProxyAvatar, object]:
        if not isinstance(avatarId, bytes) or avatarId != b"admin":
            username = (
                avatarId.decode("utf-8", errors="replace")
                if isinstance(avatarId, bytes)
                else "unknown"
            )
            log_failed_login(
                username,
                "(unavailable)",
                "unknown",
                0,
                "realm",
                "invalid credentials",
            )
            raise LoginDenied("invalid credentials")
        avatar = ProxyAvatar(
            self.backend_host,
            self.backend_port,
            self.backend_user,
            self.backend_password,
        )
        return interfaces[0], avatar, avatar.logout


class ProxyAvatar(ConchUser):
    """SSH user avatar; session channels are proxied to the backend."""

    def __init__(
        self,
        backend_host: bytes,
        backend_port: int,
        backend_user: bytes,
        backend_password: bytes,
    ) -> None:
        ConchUser.__init__(self)
        self.username = "admin"
        self.backend_host = backend_host
        self.backend_port = backend_port
        self.backend_user = backend_user
        self.backend_password = backend_password
        self.channelLookup[b"session"] = session.SSHSession

    def logout(self) -> None:
        pass


components.registerAdapter(ProxySession, ProxyAvatar, session.ISession)
