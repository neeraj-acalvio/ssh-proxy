"""SSH server factory for the login proxy."""

from __future__ import annotations

from twisted.conch.ssh import _kex, connection, factory, keys
from twisted.python.filepath import FilePath

from ssh_proxy.auth import ProxySSHUserAuthServer
from ssh_proxy.keys import load_or_create_host_key


class ProxySSHFactory(factory.SSHFactory):
    """SSH server factory with generated host keys."""

    services = {
        b"ssh-userauth": ProxySSHUserAuthServer,
        b"ssh-connection": connection.SSHConnection,
    }

    def __init__(self, keys_dir: FilePath) -> None:
        self._keys_dir = keys_dir

    def getPublicKeys(self) -> dict[bytes, keys.Key]:
        key = load_or_create_host_key(self._keys_dir)
        return {key.sshType(): key}

    def getPrivateKeys(self) -> dict[bytes, keys.Key]:
        key = load_or_create_host_key(self._keys_dir)
        return {key.sshType(): key}

    def getPrimes(self) -> dict[int, list[tuple[int, int]]] | None:
        return {
            2048: [_kex.getDHGeneratorAndPrime(b"diffie-hellman-group14-sha1")],
        }
