#!/usr/bin/env python3
"""Twisted SSH login proxy — port 4222, forwards shells to localhost:2222."""

from __future__ import annotations

import argparse
import sys

from twisted.cred.checkers import InMemoryUsernamePasswordDatabaseDontUse
from twisted.cred.portal import Portal
from twisted.internet import reactor
from twisted.python.filepath import FilePath

from ssh_proxy.config import ProxyConfig
from ssh_proxy.factory import ProxySSHFactory
from ssh_proxy.realm import ProxyRealm


def parse_args(argv: list[str] | None = None) -> ProxyConfig:
    defaults = ProxyConfig()
    parser = argparse.ArgumentParser(
        description="SSH login proxy (admin/password) forwarding shells to a backend SSH server.",
    )
    parser.add_argument("--port", type=int, default=defaults.listen_port)
    parser.add_argument("--interface", default=defaults.listen_interface)
    parser.add_argument("--backend-host", default=defaults.backend_host)
    parser.add_argument("--backend-port", type=int, default=defaults.backend_port)
    parser.add_argument("--backend-user", default=defaults.backend_user.decode())
    parser.add_argument("--backend-password", default=defaults.backend_password.decode())
    parser.add_argument("--keys-dir", default=defaults.keys_dir)
    args = parser.parse_args(argv)
    return ProxyConfig(
        listen_port=args.port,
        listen_interface=args.interface,
        backend_host=args.backend_host,
        backend_port=args.backend_port,
        backend_user=args.backend_user.encode(),
        backend_password=args.backend_password.encode(),
        keys_dir=args.keys_dir,
    )


def main(argv: list[str] | None = None) -> None:
    import ssh_proxy.session  # noqa: F401 — registers ISession adapter

    config = parse_args(argv)
    keys_dir = FilePath(config.keys_dir)

    checker = InMemoryUsernamePasswordDatabaseDontUse()
    checker.addUser(config.proxy_user, config.proxy_password)

    realm = ProxyRealm(
        config.backend_host.encode(),
        config.backend_port,
        config.backend_user,
        config.backend_password,
    )
    portal = Portal(realm, [checker])

    factory = ProxySSHFactory(keys_dir)
    factory.portal = portal

    reactor.listenTCP(
        config.listen_port, factory, interface=config.listen_interface
    )
    print(
        f"SSH proxy listening on {config.listen_interface}:{config.listen_port} "
        f"-> {config.backend_host}:{config.backend_port} "
        f"as {config.backend_user.decode()}",
        file=sys.stderr,
    )
    reactor.run()


if __name__ == "__main__":
    main()
