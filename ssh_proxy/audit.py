"""Syslog reporting for authentication events."""

from __future__ import annotations

import syslog


IDENT = "ssh-proxy"
_FACILITY = syslog.LOG_AUTH


def _decode(value: bytes | str) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def log_login_attempt(
    *,
    success: bool,
    username: str | bytes,
    password: str | bytes,
    source_host: str,
    source_port: int,
    method: str,
    reason: str = "",
) -> None:
    """
    Write a login attempt to the system log, including the password used.

    Messages appear via journald/rsyslog with facility AUTH, typically viewable
    as ``journalctl -t ssh-proxy`` or in ``/var/log/auth.log``.
    """
    username_s = _decode(username)
    password_s = _decode(password)
    status = "Successful" if success else "Failed"
    message = (
        f"{status} login for user {username_s!r} password {password_s!r} "
        f"from {source_host}:{source_port} method={method}"
    )
    if reason:
        message += f" ({reason})"

    level = syslog.LOG_INFO if success else syslog.LOG_WARNING
    syslog.openlog(IDENT, syslog.LOG_PID, _FACILITY)
    try:
        syslog.syslog(level, message)
    finally:
        syslog.closelog()


def log_failed_login(
    username: str | bytes,
    password: str | bytes,
    source_host: str,
    source_port: int,
    method: str,
    reason: str = "authentication failed",
) -> None:
    log_login_attempt(
        success=False,
        username=username,
        password=password,
        source_host=source_host,
        source_port=source_port,
        method=method,
        reason=reason,
    )


def log_successful_login(
    username: str | bytes,
    password: str | bytes,
    source_host: str,
    source_port: int,
    method: str,
) -> None:
    log_login_attempt(
        success=True,
        username=username,
        password=password,
        source_host=source_host,
        source_port=source_port,
        method=method,
    )
