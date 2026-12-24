# jms-ssh-proxy

A lightweight, single-binary Rust local SSH proxy for [JumpServer](https://www.jumpserver.org/) that authenticates via a JumpServer API credential (**Access Key**, **Private Token**, or **Bearer Token**), mints short-lived connection tokens on demand, and transparently bridges local OpenSSH clients (`ssh`, `scp`, `sftp`, `rsync`, `git`, `ssh -L`) to JumpServer KoKo.

## Why

When a JumpServer bastion enforces interactive MFA (`keyboard-interactive`) on direct SSH logins, automated scripts, `git` remotes, `scp`/`sftp`, and non-interactive tooling cannot log in directly.

`jms-ssh-proxy` solves this cleanly without bypassing JumpServer RBAC or session auditing:

```text
local ssh / scp / sftp / git
        │  connects to 127.0.0.1:22220 (authenticated by local SSH pubkey)
        ▼
  jms-ssh-proxy (Rust / russh)
        │  1. Resolves target asset via GET /api/v1/perms/users/self/assets/ (cached)
        │  2. Mints one-time token via POST /api/v1/authentication/connection-token/
        │  3. Connects to KoKo (:2222) as JMS-<token_id> / <token_value>
        │  4. Bridges exec, interactive shell/PTY, SFTP, and direct-tcpip channels
        │  5. Best-effort expires token on disconnect
        ▼
  JumpServer KoKo ──► Target Host
```

## Features

- **Single native binary** (Rust + `tokio` + `russh` + `reqwest`), ~15 MB RSS, zero runtime dependencies.
- **All JumpServer API auth modes**:
  - Access Key (`JMS_ACCESS_KEY_ID` + `JMS_ACCESS_KEY_SECRET`, RFC HTTP Signature HMAC-SHA256)
  - Private Token (`JMS_PRIVATE_TOKEN`)
  - Bearer Token (`JMS_BEARER_TOKEN` / `JMS_TOKEN`)
- **Single-port multi-host routing**: parses the target host and account directly from the SSH username (`root@192.0.2.10`, `alice@root@192.0.2.10`, `192.0.2.10`, or `ops#192.0.2.10`).
- **Full SSH channel bridging**: `exec`, interactive `shell` + PTY + window resize, fast pipelined `sftp` (`scp` / `sftp` via target host's native `sftp-server` with automatic fallback to KoKo SFTP), and `direct-tcpip` (`ssh -L`).
- **Optional SOCKS5 proxy** (`JMS_SOCKS_PROXY=socks5h://127.0.0.1:1080`) for both REST API and KoKo SSH traffic.
- **Local access control**: listens on `127.0.0.1` and validates local client public keys against `~/.ssh/id_{ed25519,rsa}.pub` and `~/.ssh/authorized_keys` by default.

## Build & Install

```bash
cargo build --release
install -m 755 target/release/jms-ssh-proxy ~/.local/bin/jms-ssh-proxy
```

## Configuration

Copy `jms.env.example` to `~/.jms.env` and lock down permissions:

```bash
cp jms.env.example ~/.jms.env
chmod 600 ~/.jms.env
```

Edit `~/.jms.env`:

```dotenv
JMS_BASE_URL=https://jms.example.com
JMS_KOKO_HOST=jms.example.com
JMS_KOKO_PORT=2222
# Optional SOCKS5 proxy:
# JMS_SOCKS_PROXY=socks5h://127.0.0.1:1080
JMS_ORG_ID=00000000-0000-0000-0000-000000000002
JMS_DEFAULT_ACCOUNT=root

# Option 1 (recommended): Access Key from JumpServer Profile -> Access Keys
JMS_ACCESS_KEY_ID=your-access-key-id
JMS_ACCESS_KEY_SECRET=your-access-key-secret
```

All variables can also be provided via process environment variables (which override `~/.jms.env`), or a custom file via `--env /path/to/file`.

## Usage

### 1. Probe end-to-end connectivity

```bash
jms-ssh-proxy probe 192.0.2.10
```

Runs 4 checks: API profile auth → asset lookup → connection-token minting → live KoKo SSH command (`echo CHANNEL_OK && hostname`).

### 2. List permitted assets or run one-shot commands

```bash
jms-ssh-proxy assets 192.0.2
jms-ssh-proxy exec 192.0.2.10 -- 'hostname && uptime'
```

### 3. Run the local forwarding daemon

```bash
jms-ssh-proxy serve --host 127.0.0.1 --port 22220
```

Then point `~/.ssh/config` entries at the local proxy:

```sshconfig
Host my-host-1
    HostName 127.0.0.1
    Port 22220
    User root@192.0.2.10
    IdentityFile ~/.ssh/id_rsa
    IdentitiesOnly yes
```

Now standard commands work seamlessly:

```bash
ssh my-host-1 'hostname'
scp local.bin my-host-1:/tmp/remote.bin
sftp my-host-1
```

> **Fast SFTP mode (`JMS_SFTP_MODE=exec`, enabled by default)**: JumpServer KoKo's built-in SFTP handler often chroots to `/tmp` and serializes small packets. By default, `jms-ssh-proxy` rewrites `subsystem("sftp")` to launch the target host's native `sftp-server` over KoKo's `exec` channel (with automatic fallback to KoKo SFTP if `exec` is rejected), restoring full OpenSSH pipelined throughput and full filesystem paths. Set `JMS_SFTP_MODE=koko` (or `--sftp-mode koko`) to use KoKo's built-in SFTP handler instead, or `JMS_SFTP_EXEC_CMD` to customize the remote `sftp-server` path.

### Optional: `systemd --user` service

```ini
# ~/.config/systemd/user/jms-ssh-proxy.service
[Unit]
Description=JumpServer SSH-to-KoKo local proxy
After=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/jms-ssh-proxy serve --host 127.0.0.1 --port 22220
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now jms-ssh-proxy.service
```

## License

MIT
