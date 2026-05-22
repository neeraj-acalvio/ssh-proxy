"""Syslog reporting for authentication events."""

from __future__ import annotations

import syslog


IDENT = "ssh-proxy"
_FACILITY = syslog.LOG_AUTH


def log_failed_login(
    username: str,
    source_host: str,
    source_port: int,
    method: str,
    reason: str = "authentication failed",
) -> None:
    """
    Write a failed SSH login attempt to the system log.

    Messages appear via journald/rsyslog with facility AUTH, typically viewable
    as ``journalctl -t ssh-proxy`` or in ``/var/log/auth.log``.
    """
    syslog.openlog(IDENT, syslog.LOG_PID, _FACILITY)
    try:
        message = (
            f"Failed login for user {username!r} from {source_host}:{source_port} "
            f"method={method} ({reason})"
        )
        syslog.syslog(syslog.LOG_WARNING, message)
    finally:
        syslog.closelog()
