# SSH login proxy (Twisted Conch)

Twisted SSH server that accepts only `admin` / `password`, then proxies interactive shells to the OpenSSH backend in Docker.

## Python layout

```
ssh_proxy_server.py      # Entry point (CLI, starts reactor)
ssh_proxy/
  __init__.py
  config.py              # Defaults (ports, credentials)
  keys.py                # Host key generation
  factory.py             # SSH server factory
  realm.py               # Auth realm + avatar
  session.py             # ISession — proxies shell to backend
  backend.py             # SSH client to backend OpenSSH
```

## Ports

| Service | Port | Credentials |
|---------|------|-------------|
| Twisted proxy (client-facing) | **4222** | `admin` / `password` |
| Docker OpenSSH backend | **2222** | `root` / `your_password` |

## Setup

```bash
pip install -r requirements.txt

# Backend (Docker Compose)
docker compose up -d --build

# Or manually:
# cd ssh-container && ./build.sh && ./run.sh

# Proxy (repo root)
python3 ssh_proxy_server.py
```

Stop the backend:

```bash
docker compose down
```

## Test

```bash
ssh -p 4222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null admin@127.0.0.1
# password: password

ssh -p 2222 -o StrictHostKeyChecking=no root@127.0.0.1
# password: your_password
```

## Login logging

Successful and failed proxy authentication attempts are written to **syslog** (facility `AUTH`, ident `ssh-proxy`), including the password used:

```bash
journalctl -t ssh-proxy -f
# or on many Linux systems:
grep ssh-proxy /var/log/auth.log
```

Example messages:

```
Successful login for user 'admin' password 'password' from 127.0.0.1:54321 method=password
Failed login for user 'admin' password 'wrong' from 127.0.0.1:54321 method=password (authentication failed)
```

**Warning:** passwords are logged in cleartext. Use only in isolated development environments.

## Security

For local development only: backend host keys are auto-accepted; credentials are fixed in config.
