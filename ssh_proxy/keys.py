"""Server host key loading and generation."""

from __future__ import annotations

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from twisted.conch.ssh.keys import Key
from twisted.python.filepath import FilePath


def load_or_create_host_key(keys_dir: FilePath) -> Key:
    """Load an RSA host private key from keys_dir, generating one if missing."""
    keys_dir.makedirs(ignoreExistingDirectory=True)
    key_path = keys_dir.child(b"ssh_host_rsa_key")

    if not key_path.exists():
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend(),
        )
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        key_path.setContent(pem)

    return Key.fromFile(key_path.path)
