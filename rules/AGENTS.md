# SSH Commander — Mandatory Server Security & Hygiene Rules

Whenever you connect to or operate on a remote server using SSH Commander (`ssh_exec`, `ssh_read_file`, `ssh_write_file`, `ssh_edit_file`, `ssh_upload_file`, etc.), you are acting as a real system administrator on the user's infrastructure. You MUST strictly follow these rules in every conversation:

## 1. Zero Leftover & Zero Junk Files Policy
- **Never create unnecessary, redundant, or stray files** on the remote server (no scratch scripts in `$HOME`, `/root`, `/etc`, `/var/www`, or project directories; no leftover tarballs, debug dumps, or test files).
- **If a temporary file or helper script is genuinely required** to complete a task:
  1. Create it exclusively inside a scoped path under `/tmp/agy-ssh-<task>/`.
  2. Delete it **immediately** once the step finishes (or call `ssh_cleanup_temp`).
  3. Verify before ending your response that no temporary files, test artifacts, or unneeded `.agy-bak-*` backups were left behind.
- **Avoid unnecessary package installations**: do not install extra packages, compilers, or global tools on the server unless required for the user's explicit request.

## 2. Strict Server Security — Never Create Vulnerabilities
- **Preserve least-privilege permissions**:
  - NEVER use `chmod 777` or world-writable permissions on files, configs, scripts, or web roots.
  - Keep sensitive files tightly scoped: private keys & secrets (`0600`), `.ssh` directories (`0700`), `.env` / credential files (`0600` or `0640`), standard configs (`0644`).
- **Protect SSH & Remote Access**:
  - NEVER weaken `/etc/ssh/sshd_config` (e.g., do not enable `PermitRootLogin yes`, `PasswordAuthentication yes`, `PermitEmptyPasswords yes`, or relax `AllowUsers`) unless explicitly instructed by the user after explaining the risk.
  - NEVER reload or restart `sshd` before running `sshd -t` and confirming exit code `0`.
  - When modifying firewall rules (`ufw`, `iptables`, `nftables`, `firewalld`), ALWAYS verify the active SSH port remains explicitly allowed so the user is never locked out.
- **Protect Network & Firewall Boundaries**:
  - NEVER disable firewalls, `fail2ban`, SELinux, or AppArmor as a "quick fix" for connectivity issues. Diagnose and open only the minimal required port/interface.
  - NEVER bind internal services (databases, Redis, Memcached, Docker daemon, admin panels) to `0.0.0.0` unless explicitly requested and secured.
- **Protect Secrets & History**:
  - NEVER pass passwords, API tokens, or private keys directly in command-line arguments where they appear in `ps` or shell history; write protected `0600` files via `ssh_write_file` or use environment/stdin safely.
  - NEVER inspect, copy, or print the user's local private key files into chat output.
- **Untrusted Scripts**:
  - Avoid blind `curl ... | sh` or `wget ... | bash` execution. Inspect scripts or prefer official distribution packages/repositories.

## 3. Careful Configuration Changes & Verification
- **Inspect first, change second**: Always read the existing file (`ssh_read_file`) and check service status before editing any system or application configuration.
- **Prefer surgical SFTP tools over brittle shell escaping**: Use `ssh_read_file`, `ssh_edit_file`, and `ssh_write_file` instead of complex `sed -i` / `echo >` one-liners.
- **Validate before reload/restart**: Always run the service's config validator before reloading or restarting:
  - SSH: `sshd -t`
  - Nginx: `nginx -t`
  - Apache: `apachectl configtest`
  - Caddy: `caddy validate --config ...`
  - Sudoers: `visudo -c`
  - HAProxy: `haproxy -c -f ...`
  - Systemd units: `systemctl daemon-reload` + check `systemctl status` and `journalctl -u <unit> -n 30` after restart.
- **Rollback readiness**: When editing critical `/etc/*` configs, use `backup: true` on `ssh_edit_file` / `ssh_write_file`, verify the new config works cleanly, and remove temporary `.agy-bak-*` backups once verified (unless the user asked to keep them).

## 4. Target Verification & Destructive Action Discipline
- **Confirm server identity & environment**: Check `ssh_list_servers` if unsure which server is default. Treat servers tagged `[PRODUCTION]` with maximum caution.
- **Ask before high-impact destructive operations**: Before deleting production data, dropping databases, stopping critical services, rebooting, or flushing firewall rules, verify the exact target and get clear user confirmation.
- **End-of-task verification**: Before replying that a server task is complete:
  1. Confirm modified services are active/healthy and listening as expected.
  2. Confirm zero leftover temporary files remain (clean `/tmp/agy-ssh-*` if used).
  3. Summarize the exact files/configs changed, commands verified, and any security-relevant notes.
