# Security Policy

## Security Architecture & Guarantees

SSH Commander is engineered with defense-in-depth for managing production Linux/Unix servers from AI chats:

1. **Private Key Isolation:** Private keys remain on your local filesystem (`~/.ssh` or your chosen path). The MCP server reads keys directly from disk during SSH handshakes; key contents are never serialized into tool responses, audit logs, or model context.
2. **Encrypted Local Credential Storage:** Optional key passphrases or passwords are encrypted at rest with **AES-256-GCM** using a randomly generated 32-byte per-installation master key stored in Antigravity's isolated `${PLUGIN_DATA}` directory (mode `0600`).
3. **App-Only Configuration Tools:** Profile management, credential saving, and local key scanning use MCP Apps `visibility: ["app"]` tools that are hidden from AI models.
4. **Host Key Verification (TOFU / Strict):** Server host key SHA256 fingerprints are recorded on first trust (`accept-new`) and verified on every subsequent connection. Unexpected fingerprint changes immediately abort the connection with a `HOST KEY MISMATCH` alert.
5. **Server-Side Command Guardrails:** Catastrophic patterns (such as `rm -rf /` and fork bombs) are hard-blocked; high-impact actions (`reboot`, firewall flushes, disk formatting, raw `dd` writes) require explicit confirmation; `chmod 0777` file writes are refused.
6. **Always-On Operational Rules (`rules/AGENTS.md`):** Every AI model operating with this plugin receives mandatory hygiene rules enforcing zero leftover files (`/tmp/agy-ssh-*` cleanup), syntax validation before service reloads (`sshd -t`, `nginx -t`, `visudo -c`), and least-privilege permissions.

## Reporting a Vulnerability

If you discover a security vulnerability in SSH Commander, please **do not** open a public GitHub issue with exploit details. Instead:

1. Use GitHub's **Private Vulnerability Reporting** (Security Advisories) on this repository if enabled, or contact the repository maintainer privately.
2. Include a clear description of the issue, reproduction steps, and affected component (`server/ssh-engine.mjs`, `server/guardrails.mjs`, `server/store.mjs`, etc.).
3. Allow reasonable time to investigate and release a fix before public disclosure.
