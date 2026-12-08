---
name: ssh-server-ops
description: >-
  Operational runbook for connecting to, administering, debugging, and securing remote Linux/Unix servers via SSH Commander. Use whenever the user asks to configure an SSH connection, run server administration tasks, edit remote configs, inspect logs/services, deploy updates, or audit server hygiene.
---

# SSH Commander — Server Operations Runbook

## 1. Connecting & Onboarding a New Server
1. Call `ssh_list_servers` first to see what servers are already saved and which one is the default.
2. If no server is configured — or the user wants to add/edit an IP, port, username, or pick an SSH key from their machine — call `ssh_open_manager` (passing `prefill_host`, `prefill_port`, `prefill_username`, or `prefill_name` if the user already mentioned them).
3. Guide the user to select their SSH key (auto-discovered from `~/.ssh` or custom path), click **Test Connection** to inspect the 5-stage verification report (Input/Key → TCP latency → SSH Handshake/Host Fingerprint → Auth → Remote System Probe), and click **Save Server**.
4. Once saved, you can immediately run `ssh_test_connection` or `ssh_system_info` to confirm live readiness.

## 2. Acting as a Real User on the Server
You have full remote capability across every chat:
- **`ssh_exec`**: Run shell commands (supports `cwd`, `env`, `timeout_sec`, `pty`).
- **`ssh_read_file`**: Read remote files cleanly with line numbers and binary detection.
- **`ssh_edit_file`**: Exact search-and-replace edits over SFTP (atomic write, preserves permissions, optional `backup: true`).
- **`ssh_write_file`**: Create or replace files atomically over SFTP (supports `mode`, `backup`, `create_dirs`).
- **`ssh_list_dir` / `ssh_stat_path`**: Inspect directory listings and file metadata/permissions.
- **`ssh_upload_file` / `ssh_download_file`**: Transfer files reliably over SFTP.
- **`ssh_system_info`**: Safe read-only server health check (OS, kernel, load, RAM, disk, failed systemd units, leftover temp files).
- **`ssh_cleanup_temp`**: Inspect (`dry_run: true`) or remove leftover `/tmp/agy-ssh-*` files.

## 3. Safe Remote Configuration Workflow
Follow this exact sequence whenever modifying server configs (Nginx, Caddy, SSH, systemd, Docker, PostgreSQL, UFW, etc.):
1. **Inspect**: Read current config with `ssh_read_file` and inspect current service state (`systemctl status <svc>`).
2. **Edit safely**: Use `ssh_edit_file` (or `ssh_write_file`) with `backup: true` on sensitive `/etc/` files. Never set `0777` permissions.
3. **Validate syntax BEFORE reload**:
   - `sshd -t`
   - `nginx -t`
   - `apachectl configtest`
   - `visudo -c`
   - `caddy validate --config /etc/caddy/Caddyfile`
4. **Reload gracefully** (prefer `reload` over `restart` when supported), then verify with `systemctl is-active <svc>` and check recent logs (`journalctl -u <svc> -n 25 --no-pager`).
5. **Clean up**: Once the new configuration is verified healthy, remove any temporary `.agy-bak-*` file (unless the user asked to keep backups) and remove any temporary files under `/tmp/agy-ssh-*`.

## 4. Zero-Clutter Hygiene Check
Before concluding any multi-step server task:
- If you created any temporary helper file or download, verify it is deleted.
- Run `ssh_cleanup_temp` (with `dry_run: true` first or directly if you used `/tmp/agy-ssh-*`) when temporary files were touched.
- Report clearly to the user: what was changed, how it was verified, and confirmation that no temporary/junk files remain.
