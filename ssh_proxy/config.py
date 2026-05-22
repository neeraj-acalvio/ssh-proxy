"""Shared configuration defaults."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ProxyConfig:
    listen_port: int = 4222
    listen_interface: str = "0.0.0.0"
    backend_host: str = "127.0.0.1"
    backend_port: int = 2222
    backend_user: bytes = b"root"
    backend_password: bytes = b"your_password"
    proxy_user: bytes = b"admin"
    proxy_password: bytes = b"password"
    keys_dir: str = "server_keys"
