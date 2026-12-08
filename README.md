<p align="center">
  <img src="assets/logo.svg" alt="SSH Commander Logo" width="96" height="96" />
</p>

<h1 align="center">SSH Commander — Antigravity Plugin</h1>

<p align="center">
  <strong>Secure, full-featured SSH &amp; SFTP integration for Antigravity with an interactive MCP App UI, local SSH key picker, live 5-stage connection diagnostics, and always-on server security guardrails.</strong>
</p>

<p align="center">
  <img alt="Node >= 20" src="https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js&logoColor=white" />
  <img alt="MCP & SEP-1865 App" src="https://img.shields.io/badge/MCP-App%20%2B%20Server-4F8CFF" />
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-blue" />
</p>

---

## Overview

**SSH Commander** turns Antigravity into a disciplined, security-conscious Linux/Unix system administrator across **every conversation and workspace**.

Instead of pasting credentials into chat or wrapping fragile shell commands, you configure your servers once inside an interactive **MCP App UI** (choosing IP/host, port, username, and an existing SSH private key from your machine), verify connectivity with a live **5-stage diagnostic check**, and then let AI models operate on your server like a real user — backed by **always-on hygiene rules** and **server-side safety guardrails**.

## Key Features

### 1. Interactive MCP App UI (Sidebar, Side Pane `+`, and Inline Chat)

- **Multi-Server Profiles:** Store multiple servers with aliases, IP/hostname, custom SSH port, username, environment safety tags (`production`, `staging`, `development`, `lab`), default working directory, and notes for AI models.
- **Automatic Local SSH Key Discovery:** Scans `~/.ssh` for private keys (`ED25519`, `RSA`, `ECDSA`, `PEM`, `PKCS#8`, `PuTTY PPK`), detects passphrase-encrypted keys, displays `.pub` SHA256 fingerprints/comments, and validates custom key paths.
- **1-Click `~/.ssh/config` Import:** Automatically parses your existing `~/.ssh/config` host aliases for instant onboarding.
- **Live 5-Stage Connection Diagnostics (Before or After Saving):**
  1. **Input & Key Validation** — verifies host, port, key format, and passphrase requirements.
  2. **TCP Reachability & Latency** — measures exact TCP handshake RTT (`ms`) and pinpoints DNS/firewall/port errors.
  3. **SSH Handshake & Host Key Verification** — enforces `accept-new` (TOFU), `strict`, or `off` host key verification with SHA256 fingerprint tracking and MITM mismatch alerts.
  4. **Authentication Verification** — tests SSH key or optional password login with actionable troubleshooting hints on failure.
  5. **Remote System Probe** — collects hostname, user/UID, privilege level (`root` / `passwordless-sudo` / `standard-user`), OS distro, kernel, CPU/RAM, root disk usage, and uptime.
- **Security & Audit Log View:** Inspect every remote command and file change executed by models, with timestamps, exit codes, and durations.

### 2. Full Real-User Access Across Every Chat

Once configured, models automatically have access to pooled, keepalive-enabled SSH & SFTP tools in any chat:

| Tool                  | Purpose                                                                                            |
| --------------------- | -------------------------------------------------------------------------------------------------- |
| `ssh_open_manager`    | Open the interactive SSH Commander UI (supports optional host/port/user prefill)                   |
| `ssh_list_servers`    | List saved server profiles, environment tags, default server, and last test status                 |
| `ssh_test_connection` | Run the live 5-stage diagnostic test and render the telemetry card                                 |
| `ssh_exec`            | Run shell commands with `cwd`, `env`, `timeout_sec`, optional `pty`, and output truncation         |
| `ssh_read_file`       | Read remote text files over SFTP with line numbers, range slicing, and binary detection            |
| `ssh_edit_file`       | Surgical exact-match search-and-replace over SFTP with atomic writes & optional backup             |
| `ssh_write_file`      | Atomic SFTP file writes preserving permissions, rejecting `0777`, with optional backup             |
| `ssh_list_dir`        | Structured SFTP directory listing (type, permissions, size, mtime)                                 |
| `ssh_stat_path`       | Check remote path existence, permissions, size, and timestamps                                     |
| `ssh_upload_file`     | Upload a local file to the remote server via SFTP                                                  |
| `ssh_download_file`   | Download a remote file to your local machine via SFTP                                              |
| `ssh_system_info`     | Safe read-only health snapshot (OS, load, RAM, disk, failed systemd units, `/tmp/agy-ssh-*` check) |
| `ssh_cleanup_temp`    | Inspect (`dry_run: true`) or remove temporary `/tmp/agy-ssh-*` files                               |

### 3. Multi-Layer Security & Zero-Leftover-Files Enforcement

- **Always-On Rules (`rules/AGENTS.md`):** Automatically injected into every chat while the plugin is enabled, reminding every model to:
  - Never leave stray scripts, test files, or junk artifacts on the server (any required scratch files must live under `/tmp/agy-ssh-<task>/` and be deleted immediately).
  - Always inspect existing configs before editing and validate syntax (`sshd -t`, `nginx -t`, `apachectl configtest`, `caddy validate`, `visudo -c`) before reloading services.
  - Never weaken SSH security, disable firewalls, bind internal services to `0.0.0.0` carelessly, or set `chmod 777`.
- **Server-Side Hard Guardrails (`server/guardrails.mjs`):**
  - Hard-blocks catastrophic patterns (`rm -rf /`, fork bombs).
  - Gates high-impact operations (`reboot`, `shutdown`, `ufw disable`, `iptables -F`, `mkfs`, raw `dd` to block devices, recursive `chown` on system roots) behind explicit `confirm_dangerous: true`.
  - Rejects `0777` permission writes and automatically redacts secrets/private keys from errors.
- **Complete Secret Isolation:**
  - Local private keys remain untouched on disk and **never** enter model context.
  - Optional key passphrases or passwords are encrypted at rest with **AES-256-GCM** using a per-installation random key in `${PLUGIN_DATA}` and are only accessible via `app-only` (`visibility: ["app"]`) UI tools.

---

## Installation (Antigravity)

### Prerequisites

- **Node.js 20+** (Node 22 or 24 recommended)
- **Antigravity** installed

### Option A: Windows (PowerShell)

```powershell
git clone https://github.com/ifekri/sshCommander.git "$env:USERPROFILE\.gemini\config\plugins\ssh-commander"
cd "$env:USERPROFILE\.gemini\config\plugins\ssh-commander"
npm install --omit=dev
```

### Option B: macOS / Linux (Bash / Zsh)

```bash
git clone https://github.com/ifekri/sshCommander.git ~/.gemini/config/plugins/ssh-commander
cd ~/.gemini/config/plugins/ssh-commander
npm install --omit=dev
```

> **Note:** `ui/app.html` ships pre-bundled so end users only need `npm install --omit=dev`. If you modify UI source files under `ui/src/`, install devDependencies (`npm install`) and rebuild with `npm run build:ui`.

Antigravity automatically discovers plugins placed in `~/.gemini/config/plugins/ssh-commander/` — no manual config editing is required.

### First-Time Usage

1. Open **SSH Commander** from Antigravity's **left sidebar**, the **side pane `+` menu**, or ask any model: _"Open SSH Commander to add my server"_.
2. Enter your **Server IP / Hostname**, **Port**, and **Username**, or click a detected host from `~/.ssh/config`.
3. Select an existing SSH private key discovered from `~/.ssh` (or provide a custom path).
4. Click **Test Connection** to run the 5-stage diagnostic check and view the remote system telemetry.
5. Click **Save Server**. From that point on, ask any model in any chat to inspect logs, deploy updates, edit configs, or troubleshoot your server.



## Development & Testing

```bash
# Install all dependencies (including esbuild & MCP ext-apps SDK)
npm install

# Rebuild the self-contained MCP App UI bundle (ui/app.html)
npm run build:ui

# Run all unit and live SSH2/MCP integration tests
npm test
```

The automated test suite spins up a real local `ssh2` server on `127.0.0.1` with ephemeral generated keys to verify:

- Guardrail blocking & warning rules
- AES-256-GCM credential encryption & secret isolation
- Local SSH key discovery & encrypted-key detection
- Full 5-stage connection test, remote exec, and TOFU host key mismatch detection
- MCP tool/resource registration, UI entrypoints, and `app-only` visibility

---

## Security

See [SECURITY.md](SECURITY.md) for our threat model, credential storage details, and responsible disclosure guidelines.

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

Released under the [MIT License](LICENSE).
