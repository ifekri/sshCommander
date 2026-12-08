#!/usr/bin/env node
/**
 * SSH Commander MCP Server
 *
 * Exposes:
 * - Interactive MCP App UI (`ui://ssh-commander/app.html`) for server configuration,
 *   local SSH key discovery/selection, 1-click ~/.ssh/config import, live 5-stage
 *   connection testing, and audit log viewing.
 * - Full-featured SSH & SFTP tools for AI models across every chat, backed by
 *   built-in safety guardrails, secret redaction, atomic writes, and audit logging.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';

import { ProfileStore } from './store.mjs';
import { SshEngine } from './ssh-engine.mjs';
import { discoverLocalSshKeys, inspectPrivateKeyFile, scanSshConfig } from './key-scanner.mjs';
import { evaluateCommandSafety, isSensitiveConfigPath, sanitizeRemotePath } from './guardrails.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PLUGIN_ROOT = path.resolve(__dirname, '..');

const APP_URI = 'ui://ssh-commander/app.html';
const APP_MIME = 'text/html;profile=mcp-app';

function parseCliDataDir() {
  for (const arg of process.argv.slice(2)) {
    if (arg.startsWith('--data-dir=')) {
      return arg.slice('--data-dir='.length).trim();
    }
  }
  return process.env.SSH_COMMANDER_DATA_DIR || undefined;
}

function loadAppHtml() {
  const overridePath = process.env.SSH_COMMANDER_APP_HTML;
  const htmlPath = overridePath ? path.resolve(overridePath) : path.join(PLUGIN_ROOT, 'ui', 'app.html');
  if (fs.existsSync(htmlPath)) {
    return fs.readFileSync(htmlPath, 'utf8');
  }
  return `<!doctype html><html><body style="font-family:system-ui;padding:24px;"><h2>SSH Commander UI not built</h2><p>Run <code>npm run build:ui</code> in ${PLUGIN_ROOT}.</p></body></html>`;
}

function formatTestText(result) {
  const statusIcon = result.ok ? 'PASS' : 'FAIL';
  const lines = [
    `SSH Connection Test: ${statusIcon}`,
    `Target: ${result.username}@${result.host}:${result.port} (${result.authMethod})`,
    `Total time: ${result.totalLatencyMs}ms${result.tcpLatencyMs != null ? ` (TCP ${result.tcpLatencyMs}ms)` : ''}`,
  ];
  if (result.hostFingerprint) {
    lines.push(`Host Fingerprint: ${result.hostFingerprint}${result.hostKeyNewlyTrusted ? ' [newly trusted]' : ''}`);
  }
  lines.push('', 'Stages:');
  for (const st of result.stages || []) {
    lines.push(`  - [${st.status.toUpperCase()}] ${st.label} (${st.durationMs}ms): ${st.detail}`);
  }
  if (result.remoteInfo) {
    const r = result.remoteInfo;
    lines.push(
      '',
      'Remote System Info:',
      `  Hostname:  ${r.hostname}`,
      `  User:      ${r.user} (uid=${r.uid}, privilege=${r.privilege})`,
      `  OS:        ${r.os}`,
      `  Kernel:    ${r.kernel} (${r.arch})`,
      `  CPU/RAM:   ${r.cpus} vCPU | RAM ${r.memory}`,
      `  Disk (/):  ${r.diskRoot}`,
      `  Uptime:    ${r.uptime}`,
      `  Home:      ${r.home}`,
    );
  }
  if (!result.ok) {
    lines.push('', `Error: ${result.error}`);
    if (result.troubleshootingHint) {
      lines.push(`Hint: ${result.troubleshootingHint}`);
    }
  }
  return lines.join('\n');
}

export function createSshCommanderServer({ dataDir } = {}) {
  const store = new ProfileStore(dataDir ?? parseCliDataDir());
  const engine = new SshEngine(store);

  const server = new McpServer(
    { name: 'ssh-commander', version: '1.0.0' },
    { capabilities: { tools: {}, resources: {} } },
  );

  // ---------------------------------------------------------------------------
  // UI Resource (SEP-1865 MCP App)
  // ---------------------------------------------------------------------------
  server.registerResource(
    'ssh-commander-app',
    APP_URI,
    {
      title: 'SSH Commander',
      description: 'Interactive SSH server manager, local key picker, connection tester, and audit viewer.',
      mimeType: APP_MIME,
      _meta: { ui: { prefersBorder: false } },
    },
    async () => ({
      contents: [
        {
          uri: APP_URI,
          mimeType: APP_MIME,
          text: loadAppHtml(),
        },
      ],
    }),
  );

  function buildFullAppState(extra = {}) {
    const { servers, defaultServerId } = store.listServers();
    const keyScan = discoverLocalSshKeys();
    const sshCfg = scanSshConfig();
    const auditLog = store.getAuditLog(60);
    return {
      servers,
      defaultServerId,
      sshDir: keyScan.sshDir,
      localKeys: keyScan.keys,
      sshConfigHosts: sshCfg.hosts,
      sshConfigExists: sshCfg.exists,
      auditLog,
      ...extra,
    };
  }

  function requireServer(identifier) {
    const resolved = store.resolveServerInternal(identifier);
    if (!resolved) {
      const { servers } = store.listServers();
      if (servers.length === 0) {
        throw new Error(
          'No SSH servers are configured yet. Call ssh_open_manager so the user can add and test a server.',
        );
      }
      const names = servers.map((s) => `${s.name} (${s.username}@${s.host}:${s.port})`).join(', ');
      throw new Error(
        identifier
          ? `SSH server "${identifier}" not found. Available servers: ${names}`
          : `Multiple SSH servers configured and no default is set. Specify one of: ${names}`,
      );
    }
    return resolved;
  }

  // ---------------------------------------------------------------------------
  // 1. Model-facing UI & Discovery Tools
  // ---------------------------------------------------------------------------
  server.registerTool(
    'ssh_open_manager',
    {
      title: 'SSH Commander',
      description:
        'Open the interactive SSH Commander interface so the user can add/edit servers (IP, port, username), pick an SSH key from their system, import from ~/.ssh/config, run a live connection test, and inspect the audit log.',
      inputSchema: {
        view: z.enum(['servers', 'add', 'audit']).optional().describe('Initial tab to open'),
        prefill_host: z.string().optional().describe('Optional IP or hostname to prefill in the Add Server form'),
        prefill_port: z.number().int().min(1).max(65535).optional().describe('Optional SSH port to prefill'),
        prefill_username: z.string().optional().describe('Optional SSH username to prefill'),
        prefill_name: z.string().optional().describe('Optional profile name to prefill'),
      },
      _meta: {
        ui: { resourceUri: APP_URI },
        'com.google.antigravity/ui': {
          entrypoints: [
            { type: 'aux_pane', title: 'SSH Commander' },
            { type: 'global', title: 'SSH Commander' },
          ],
        },
      },
    },
    async (args = {}) => {
      const prefill =
        args.prefill_host || args.prefill_port || args.prefill_username || args.prefill_name
          ? {
              host: args.prefill_host || '',
              port: args.prefill_port || 22,
              username: args.prefill_username || '',
              name: args.prefill_name || '',
            }
          : null;
      const state = buildFullAppState({
        initialView: args.view || (prefill ? 'add' : 'servers'),
        prefill,
      });

      const summary =
        state.servers.length === 0
          ? `SSH Commander opened. No servers configured yet; ${state.localKeys.length} local SSH key(s) detected in ${state.sshDir}.`
          : `SSH Commander opened. ${state.servers.length} configured server(s), ${state.localKeys.length} local SSH key(s) detected.`;

      return {
        content: [{ type: 'text', text: summary }],
        structuredContent: state,
      };
    },
  );

  server.registerTool(
    'ssh_list_servers',
    {
      title: 'List SSH Servers',
      description:
        'List all saved SSH server profiles, showing their alias, host, port, username, environment tag, default flag, and last connection test status. Never exposes private keys or credentials.',
      inputSchema: {},
      annotations: { readOnlyHint: true },
    },
    async () => {
      const { servers, defaultServerId } = store.listServers();
      if (servers.length === 0) {
        return {
          content: [
            {
              type: 'text',
              text: 'No SSH servers are configured yet. Call ssh_open_manager to let the user add a server, select an SSH key, and run a connection test.',
            },
          ],
          structuredContent: { defaultServerId, servers: [] },
        };
      }
      const lines = servers.map((s) => {
        const def = s.isDefault ? ' [DEFAULT]' : '';
        const envTag = `[${s.environment.toUpperCase()}]`;
        const status = s.lastTest
          ? s.lastTest.ok
            ? `last test PASS (${s.lastTest.totalLatencyMs}ms, ${s.lastTest.remoteInfo?.os || 'online'})`
            : `last test FAIL`
          : 'untested';
        return `- ${s.name}${def} ${envTag}: ${s.username}@${s.host}:${s.port} (${s.authMethod}) — ${status}`;
      });
      return {
        content: [{ type: 'text', text: `Configured SSH servers (${servers.length}):\n${lines.join('\n')}` }],
        structuredContent: { defaultServerId, servers },
      };
    },
  );

  server.registerTool(
    'ssh_test_connection',
    {
      title: 'Test SSH Connection',
      description:
        'Run a full 5-stage diagnostic test (input/key check, TCP reachability & latency, SSH handshake & host fingerprint, authentication, and remote system probe) on a saved SSH server and display the results.',
      inputSchema: {
        server: z.string().optional().describe('Server name or ID (omit to test the default server)'),
      },
      annotations: { readOnlyHint: true },
      _meta: {
        ui: { resourceUri: APP_URI },
      },
    },
    async ({ server: serverRef } = {}) => {
      const srv = requireServer(serverRef);
      const result = await engine.testConnection(srv);
      store.appendAudit({
        serverId: srv.id,
        serverName: srv.name,
        tool: 'ssh_test_connection',
        target: `${srv.username}@${srv.host}:${srv.port}`,
        ok: result.ok,
        durationMs: result.totalLatencyMs,
        detail: result.ok ? `${result.remoteInfo?.hostname || srv.host} (${result.tcpLatencyMs}ms TCP)` : result.error,
      });

      const state = buildFullAppState({
        initialView: 'servers',
        selectedServerId: srv.id,
        latestTestResult: result,
      });
      return {
        content: [{ type: 'text', text: formatTestText(result) }],
        structuredContent: state,
      };
    },
  );

  // ---------------------------------------------------------------------------
  // 2. Model-facing Full SSH & SFTP Operations
  // ---------------------------------------------------------------------------
  server.registerTool(
    'ssh_exec',
    {
      title: 'Execute Remote SSH Command',
      description:
        'Execute a shell command on a configured remote server as a real user. Returns stdout, stderr, exit code, and duration. Always follow server security and zero-leftover-files rules.',
      inputSchema: {
        command: z.string().min(1).describe('Shell command to execute on the remote server'),
        server: z.string().optional().describe('Server name or ID (defaults to the active default server)'),
        cwd: z.string().optional().describe('Working directory to cd into before running the command'),
        env: z.record(z.string()).optional().describe('Optional environment variables to export for this command'),
        timeout_sec: z.number().int().min(1).max(600).optional().describe('Timeout in seconds (default 60, max 600)'),
        pty: z.boolean().optional().describe('Allocate a pseudo-TTY (useful for commands requiring a terminal)'),
        confirm_dangerous: z
          .boolean()
          .optional()
          .describe('Explicitly acknowledge a guarded high-risk command after verifying with the user'),
      },
    },
    async ({ command, server: serverRef, cwd, env, timeout_sec, pty, confirm_dangerous }) => {
      const safety = evaluateCommandSafety(command, Boolean(confirm_dangerous));
      if (!safety.allowed) {
        return {
          isError: true,
          content: [{ type: 'text', text: `BLOCKED BY SAFETY GUARDRAIL [${safety.blockedId}]: ${safety.reason}` }],
        };
      }

      const srv = requireServer(serverRef);
      const res = await engine.exec(srv, command, {
        cwd,
        env,
        timeoutSec: timeout_sec ?? 60,
        pty: Boolean(pty),
      });

      store.appendAudit({
        serverId: srv.id,
        serverName: srv.name,
        tool: 'ssh_exec',
        target: command.length > 180 ? `${command.slice(0, 180)}...` : command,
        ok: res.exitCode === 0,
        exitCode: res.exitCode,
        durationMs: res.durationMs,
        detail: cwd ? `cwd=${cwd}` : undefined,
      });

      const header = [
        `Server: ${srv.name} (${srv.username}@${srv.host}:${srv.port}) [${srv.environment.toUpperCase()}]`,
        `Exit Code: ${res.exitCode}${res.signal ? ` (signal: ${res.signal})` : ''} | Duration: ${res.durationMs}ms`,
      ];
      if (safety.warnings.length > 0) {
        header.push(`Warnings: ${safety.warnings.join(' | ')}`);
      }
      const sections = [header.join('\n')];
      if (res.stdout) sections.push(`--- STDOUT ---\n${res.stdout}`);
      if (res.stderr) sections.push(`--- STDERR ---\n${res.stderr}`);
      if (!res.stdout && !res.stderr) sections.push('(no output)');

      return {
        isError: res.timedOut,
        content: [{ type: 'text', text: sections.join('\n\n') }],
        structuredContent: {
          server: srv.name,
          environment: srv.environment,
          exitCode: res.exitCode,
          signal: res.signal,
          timedOut: res.timedOut,
          durationMs: res.durationMs,
          truncated: res.truncated,
          warnings: safety.warnings,
          stdout: res.stdout,
          stderr: res.stderr,
        },
      };
    },
  );

  server.registerTool(
    'ssh_read_file',
    {
      title: 'Read Remote File',
      description:
        'Read a text file from the remote server over SFTP with line numbers. Safer and cleaner than cat/sed over shell.',
      inputSchema: {
        path: z.string().min(1).describe('Absolute or home-relative remote file path'),
        server: z.string().optional().describe('Server name or ID (defaults to default server)'),
        start_line: z.number().int().min(1).optional().describe('First line to read (1-based)'),
        end_line: z.number().int().min(1).optional().describe('Last line to read (inclusive)'),
        max_bytes: z.number().int().min(1024).max(1048576).optional().describe('Maximum bytes to read (default 131072)'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ path: remotePath, server: serverRef, start_line, end_line, max_bytes }) => {
      const safePath = sanitizeRemotePath(remotePath);
      const srv = requireServer(serverRef);
      const res = await engine.readFile(srv, safePath, {
        startLine: start_line,
        endLine: end_line,
        maxBytes: max_bytes,
      });

      const header = res.binary
        ? `${srv.name}:${safePath} [BINARY, ${res.sizeBytes} bytes]`
        : `${srv.name}:${safePath} (lines ${res.startLine}-${res.endLine} of ${res.totalLines}${res.truncated ? ', truncated' : ''})`;

      return {
        content: [{ type: 'text', text: `${header}\n\n${res.content}` }],
        structuredContent: {
          server: srv.name,
          path: res.path,
          binary: res.binary,
          totalLines: res.totalLines,
          startLine: res.startLine,
          endLine: res.endLine,
          truncated: res.truncated,
        },
      };
    },
  );

  server.registerTool(
    'ssh_write_file',
    {
      title: 'Write Remote File',
      description:
        'Atomically write a file on the remote server via SFTP (writes temp file, preserves or applies mode, renames into place, removes temp on failure). Set backup=true when modifying sensitive system configs, and remember to remove temporary backups once verified.',
      inputSchema: {
        path: z.string().min(1).describe('Remote file path to write'),
        content: z.string().describe('Full text content to write'),
        server: z.string().optional().describe('Server name or ID (defaults to default server)'),
        mode: z.string().optional().describe('Optional octal permissions, e.g. "0644", "0600", "0755"'),
        backup: z
          .boolean()
          .optional()
          .describe('Create a timestamped backup copy before overwriting an existing file'),
        create_dirs: z.boolean().optional().describe('Create missing parent directories if needed'),
      },
    },
    async ({ path: remotePath, content, server: serverRef, mode, backup, create_dirs }) => {
      const safePath = sanitizeRemotePath(remotePath);
      if (mode && /^0?777$/.test(mode.trim())) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: 'Refused to set world-writable mode 0777 for security. Use least-privilege permissions such as 0644, 0640, 0600, or 0755.',
            },
          ],
        };
      }

      const srv = requireServer(serverRef);
      const sensitive = isSensitiveConfigPath(safePath);
      const res = await engine.writeFile(srv, safePath, content, {
        mode,
        backup: Boolean(backup),
        createDirs: Boolean(create_dirs),
      });

      store.appendAudit({
        serverId: srv.id,
        serverName: srv.name,
        tool: 'ssh_write_file',
        target: safePath,
        ok: true,
        detail: `${res.bytesWritten}B mode=${res.modeOctal}${res.backupPath ? ` backup=${res.backupPath}` : ''}`,
      });

      const notes = [];
      if (sensitive) {
        notes.push('Sensitive system config modified: validate syntax (e.g., sshd -t / nginx -t / visudo -c) before reloading.');
      }
      if (res.backupPath) {
        notes.push(`Backup created at ${res.backupPath} — remove it once verified if no longer needed.`);
      }

      return {
        content: [
          {
            type: 'text',
            text: `Wrote ${res.bytesWritten} bytes to ${srv.name}:${res.path} (mode ${res.modeOctal}).${notes.length ? '\n' + notes.join('\n') : ''}`,
          },
        ],
        structuredContent: { server: srv.name, ...res, sensitive },
      };
    },
  );

  server.registerTool(
    'ssh_edit_file',
    {
      title: 'Edit Remote File (Search & Replace)',
      description:
        'Apply surgical exact-match search-and-replace edits to a remote file over SFTP without fragile shell escaping. Fails cleanly with zero changes if any target is missing or ambiguous.',
      inputSchema: {
        path: z.string().min(1).describe('Remote file path to edit'),
        edits: z
          .array(
            z.object({
              target: z.string().min(1).describe('Exact existing text to replace'),
              replacement: z.string().describe('Replacement text'),
              replaceAll: z.boolean().optional().describe('Replace all occurrences (default false; requires unique match)'),
            }),
          )
          .min(1)
          .describe('Ordered list of search-and-replace edits'),
        server: z.string().optional().describe('Server name or ID (defaults to default server)'),
        backup: z.boolean().optional().describe('Create a timestamped backup before applying edits'),
      },
    },
    async ({ path: remotePath, edits, server: serverRef, backup }) => {
      const safePath = sanitizeRemotePath(remotePath);
      const srv = requireServer(serverRef);
      const sensitive = isSensitiveConfigPath(safePath);
      const res = await engine.editFile(srv, safePath, edits, { backup: Boolean(backup) });

      store.appendAudit({
        serverId: srv.id,
        serverName: srv.name,
        tool: 'ssh_edit_file',
        target: safePath,
        ok: true,
        detail: `${edits.length} edit(s), ${res.bytesWritten}B`,
      });

      const notes = [];
      if (sensitive) {
        notes.push('Sensitive system config edited: validate syntax before restarting/reloading the daemon.');
      }
      if (res.backupPath) {
        notes.push(`Backup saved at ${res.backupPath} — clean it up once verified if not needed.`);
      }

      return {
        content: [
          {
            type: 'text',
            text: `Applied ${edits.length} edit(s) to ${srv.name}:${res.path} (${res.bytesWritten} bytes, mode ${res.modeOctal}).${notes.length ? '\n' + notes.join('\n') : ''}`,
          },
        ],
        structuredContent: { server: srv.name, ...res, sensitive },
      };
    },
  );

  server.registerTool(
    'ssh_list_dir',
    {
      title: 'List Remote Directory',
      description: 'List files and subdirectories in a remote directory via SFTP.',
      inputSchema: {
        path: z.string().default('.').describe('Remote directory path (default ".")'),
        server: z.string().optional().describe('Server name or ID (defaults to default server)'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ path: remotePath = '.', server: serverRef } = {}) => {
      const safePath = sanitizeRemotePath(remotePath);
      const srv = requireServer(serverRef);
      const res = await engine.listDir(srv, safePath);
      const lines = res.entries.map(
        (e) => `${e.type === 'directory' ? 'd' : e.type === 'symlink' ? 'l' : '-'} ${e.modeOctal} ${String(e.size).padStart(10)} ${e.name}${e.type === 'directory' ? '/' : ''}`,
      );
      return {
        content: [
          {
            type: 'text',
            text: `${srv.name}:${res.path} (${res.count} items)\n${lines.join('\n') || '(empty directory)'}`,
          },
        ],
        structuredContent: { server: srv.name, ...res },
      };
    },
  );

  server.registerTool(
    'ssh_stat_path',
    {
      title: 'Stat Remote Path',
      description: 'Check whether a remote file or directory exists and inspect its type, size, permissions, and mtime.',
      inputSchema: {
        path: z.string().min(1).describe('Remote path to inspect'),
        server: z.string().optional().describe('Server name or ID (defaults to default server)'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ path: remotePath, server: serverRef }) => {
      const safePath = sanitizeRemotePath(remotePath);
      const srv = requireServer(serverRef);
      const res = await engine.statPath(srv, safePath);
      return {
        content: [{ type: 'text', text: JSON.stringify({ server: srv.name, ...res }, null, 2) }],
        structuredContent: { server: srv.name, ...res },
      };
    },
  );

  server.registerTool(
    'ssh_upload_file',
    {
      title: 'Upload Local File to Remote Server',
      description: 'Transfer a local file to the remote server over SFTP.',
      inputSchema: {
        local_path: z.string().min(1).describe('Absolute local file path on this machine'),
        remote_path: z.string().min(1).describe('Destination path on the remote server'),
        server: z.string().optional().describe('Server name or ID (defaults to default server)'),
        create_dirs: z.boolean().optional().describe('Create remote parent directories if missing'),
      },
    },
    async ({ local_path, remote_path, server: serverRef, create_dirs }) => {
      const safeRemote = sanitizeRemotePath(remote_path);
      const srv = requireServer(serverRef);
      const res = await engine.uploadFile(srv, local_path, safeRemote, { createDirs: Boolean(create_dirs) });
      store.appendAudit({
        serverId: srv.id,
        serverName: srv.name,
        tool: 'ssh_upload_file',
        target: `${path.basename(res.localPath)} -> ${res.remotePath}`,
        ok: true,
        detail: `${res.bytesTransferred}B`,
      });
      return {
        content: [
          {
            type: 'text',
            text: `Uploaded ${res.localPath} -> ${srv.name}:${res.remotePath} (${res.bytesTransferred.toLocaleString()} bytes).`,
          },
        ],
        structuredContent: { server: srv.name, ...res },
      };
    },
  );

  server.registerTool(
    'ssh_download_file',
    {
      title: 'Download Remote File to Local Machine',
      description: 'Transfer a file from the remote server to the local machine over SFTP.',
      inputSchema: {
        remote_path: z.string().min(1).describe('Source path on the remote server'),
        local_path: z.string().min(1).describe('Destination local path on this machine'),
        server: z.string().optional().describe('Server name or ID (defaults to default server)'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ remote_path, local_path, server: serverRef }) => {
      const safeRemote = sanitizeRemotePath(remote_path);
      const srv = requireServer(serverRef);
      const res = await engine.downloadFile(srv, safeRemote, local_path);
      store.appendAudit({
        serverId: srv.id,
        serverName: srv.name,
        tool: 'ssh_download_file',
        target: `${res.remotePath} -> ${path.basename(res.localPath)}`,
        ok: true,
        detail: `${res.bytesTransferred}B`,
      });
      return {
        content: [
          {
            type: 'text',
            text: `Downloaded ${srv.name}:${res.remotePath} -> ${res.localPath} (${res.bytesTransferred.toLocaleString()} bytes).`,
          },
        ],
        structuredContent: { server: srv.name, ...res },
      };
    },
  );

  server.registerTool(
    'ssh_system_info',
    {
      title: 'Remote Server Health & System Info',
      description:
        'Collect a safe read-only telemetry snapshot of the remote server (OS, kernel, uptime, load, CPU/RAM/disk, failed systemd units, and any leftover /tmp/agy-ssh-* temp files).',
      inputSchema: {
        server: z.string().optional().describe('Server name or ID (defaults to default server)'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ server: serverRef } = {}) => {
      const srv = requireServer(serverRef);
      const info = await engine.systemInfo(srv);
      const lines = [
        `Server: ${srv.name} [${srv.environment.toUpperCase()}] (${info.user}@${info.hostname})`,
        `OS: ${info.os} | Kernel: ${info.kernel} (${info.arch})`,
        `Privilege: ${info.privilege} | Home: ${info.home}`,
        `Uptime: ${info.uptime} | Load: ${info.loadAvg}`,
        `Resources: ${info.cpus} vCPU | RAM ${info.memory} | Disk(/) ${info.diskRoot}`,
        `Failed systemd units: ${info.failedSystemdUnits.length ? info.failedSystemdUnits.join(', ') : 'none'}`,
        `Leftover /tmp/agy-ssh-* items: ${info.leftoverTempPaths.length ? info.leftoverTempPaths.join(', ') : 'none (clean)'}`,
      ];
      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: { server: srv.name, environment: srv.environment, ...info },
      };
    },
  );

  server.registerTool(
    'ssh_cleanup_temp',
    {
      title: 'Clean Temporary Agent Files',
      description:
        'Inspect (dry_run=true) or remove any temporary files created under /tmp/agy-ssh-* on the remote server to ensure zero leftover clutter.',
      inputSchema: {
        server: z.string().optional().describe('Server name or ID (defaults to default server)'),
        dry_run: z.boolean().optional().describe('List matching temp files without deleting them (default false)'),
      },
    },
    async ({ server: serverRef, dry_run = false } = {}) => {
      const srv = requireServer(serverRef);
      const res = await engine.cleanupTemp(srv, { dryRun: Boolean(dry_run) });
      if (!dry_run && !res.clean) {
        store.appendAudit({
          serverId: srv.id,
          serverName: srv.name,
          tool: 'ssh_cleanup_temp',
          target: '/tmp/agy-ssh-*',
          ok: true,
          detail: `Removed ${res.items.length} item(s)`,
        });
      }
      const text = res.clean
        ? `${srv.name}: /tmp/agy-ssh-* is already clean (zero leftover temp files).`
        : dry_run
          ? `${srv.name}: Found ${res.items.length} temp item(s):\n${res.items.join('\n')}`
          : `${srv.name}: Cleaned up ${res.items.length} temp item(s):\n${res.items.join('\n')}`;
      return {
        content: [{ type: 'text', text }],
        structuredContent: { server: srv.name, ...res },
      };
    },
  );

  // ---------------------------------------------------------------------------
  // 3. App-Only Tools (UI <-> Local MCP Server; hidden from LLM context!)
  // ---------------------------------------------------------------------------
  const APP_ONLY = { ui: { visibility: ['app'] } };

  server.registerTool(
    'app_get_state',
    {
      title: 'Get SSH Commander UI State',
      description: 'Internal app-only state loader.',
      inputSchema: {},
      _meta: APP_ONLY,
    },
    async () => {
      const state = buildFullAppState();
      return { content: [{ type: 'text', text: 'ok' }], structuredContent: state };
    },
  );

  server.registerTool(
    'app_list_local_keys',
    {
      title: 'Discover Local SSH Keys',
      description: 'Scan ~/.ssh and optionally validate a custom key file path.',
      inputSchema: {
        extra_dir: z.string().optional(),
        inspect_path: z.string().optional(),
      },
      _meta: APP_ONLY,
    },
    async ({ extra_dir, inspect_path } = {}) => {
      const scan = discoverLocalSshKeys(extra_dir ? [extra_dir] : []);
      const inspected = inspect_path ? inspectPrivateKeyFile(inspect_path) : null;
      return {
        content: [{ type: 'text', text: 'ok' }],
        structuredContent: { sshDir: scan.sshDir, localKeys: scan.keys, inspected },
      };
    },
  );

  server.registerTool(
    'app_scan_ssh_config',
    {
      title: 'Scan Local SSH Config',
      description: 'Parse ~/.ssh/config for importable server profiles.',
      inputSchema: {},
      _meta: APP_ONLY,
    },
    async () => {
      const res = scanSshConfig();
      return { content: [{ type: 'text', text: 'ok' }], structuredContent: res };
    },
  );

  server.registerTool(
    'app_test_server',
    {
      title: 'Test SSH Connection from UI',
      description: 'Run 5-stage live diagnostic test on a saved server or unsaved form draft.',
      inputSchema: {
        id: z.string().optional(),
        host: z.string().optional(),
        port: z.number().int().min(1).max(65535).optional(),
        username: z.string().optional(),
        authMethod: z.enum(['key', 'password']).optional(),
        privateKeyPath: z.string().optional(),
        passphrase: z.string().optional(),
        password: z.string().optional(),
        connectTimeoutSec: z.number().int().min(3).max(60).optional(),
        hostKeyPolicy: z.enum(['accept-new', 'strict', 'off']).optional(),
      },
      _meta: APP_ONLY,
    },
    async (input = {}) => {
      let config = { ...input };
      if (input.id) {
        const existing = store.resolveServerInternal(input.id);
        if (existing) {
          config = {
            ...existing,
            ...Object.fromEntries(Object.entries(input).filter(([, v]) => v !== undefined && v !== '')),
            passphrase: input.passphrase ? input.passphrase : existing.passphrase,
            password: input.password ? input.password : existing.password,
          };
        }
      }
      const result = await engine.testConnection(config);
      store.appendAudit({
        serverId: config.id || 'draft',
        serverName: config.name || `${config.username || '?'}@${config.host || '?'}`,
        tool: 'ui_test_connection',
        target: `${config.username || '?'}@${config.host || '?'}:${config.port || 22}`,
        ok: result.ok,
        durationMs: result.totalLatencyMs,
        detail: result.ok ? `${result.remoteInfo?.hostname || config.host} (${result.tcpLatencyMs}ms TCP)` : result.error,
      });

      return {
        content: [{ type: 'text', text: result.ok ? 'PASS' : 'FAIL' }],
        structuredContent: {
          testResult: result,
          state: buildFullAppState(),
        },
      };
    },
  );

  server.registerTool(
    'app_save_server',
    {
      title: 'Save Server Profile',
      description: 'Save or update a server profile from the UI.',
      inputSchema: {
        id: z.string().optional(),
        name: z.string().min(1),
        host: z.string().min(1),
        port: z.number().int().min(1).max(65535).default(22),
        username: z.string().min(1),
        authMethod: z.enum(['key', 'password']).default('key'),
        privateKeyPath: z.string().optional(),
        passphrase: z.string().optional(),
        clearPassphrase: z.boolean().optional(),
        password: z.string().optional(),
        clearPassword: z.boolean().optional(),
        environment: z.enum(['production', 'staging', 'development', 'lab']).default('production'),
        defaultCwd: z.string().optional(),
        connectTimeoutSec: z.number().int().min(3).max(60).optional(),
        hostKeyPolicy: z.enum(['accept-new', 'strict', 'off']).default('accept-new'),
        notes: z.string().optional(),
        setAsDefault: z.boolean().optional(),
      },
      _meta: APP_ONLY,
    },
    async (input) => {
      const saved = store.saveServer(input);
      engine.disconnect(saved.id);
      return {
        content: [{ type: 'text', text: `Saved ${saved.name}` }],
        structuredContent: { saved, state: buildFullAppState() },
      };
    },
  );

  server.registerTool(
    'app_delete_server',
    {
      title: 'Delete Server Profile',
      description: 'Disconnect and remove a server profile.',
      inputSchema: { id: z.string().min(1) },
      _meta: APP_ONLY,
    },
    async ({ id }) => {
      engine.disconnect(id);
      const res = store.deleteServer(id);
      return {
        content: [{ type: 'text', text: `Deleted ${res.deleted}` }],
        structuredContent: { deleted: res.deleted, state: buildFullAppState() },
      };
    },
  );

  server.registerTool(
    'app_set_default_server',
    {
      title: 'Set Default Server',
      description: 'Mark a server profile as the active default.',
      inputSchema: { id: z.string().min(1) },
      _meta: APP_ONLY,
    },
    async ({ id }) => {
      store.setDefaultServer(id);
      return {
        content: [{ type: 'text', text: 'Updated default server' }],
        structuredContent: { state: buildFullAppState() },
      };
    },
  );

  server.registerTool(
    'app_reset_known_host',
    {
      title: 'Reset Known Host Fingerprint',
      description: 'Clear stored TOFU host key fingerprint for a host:port.',
      inputSchema: { host: z.string().min(1), port: z.number().int().min(1).max(65535) },
      _meta: APP_ONLY,
    },
    async ({ host, port }) => {
      store.clearKnownHost(host, port);
      return {
        content: [{ type: 'text', text: `Cleared fingerprint for ${host}:${port}` }],
        structuredContent: { cleared: `${host}:${port}`, state: buildFullAppState() },
      };
    },
  );

  server.registerTool(
    'app_clear_audit_log',
    {
      title: 'Clear Audit Log',
      description: 'Clear stored SSH command audit log.',
      inputSchema: {},
      _meta: APP_ONLY,
    },
    async () => {
      store.clearAuditLog();
      return {
        content: [{ type: 'text', text: 'Audit log cleared' }],
        structuredContent: { state: buildFullAppState() },
      };
    },
  );

  return { server, store, engine };
}

// Run stdio transport when executed directly
const isMain =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]).toLowerCase() === __filename.toLowerCase();
if (isMain) {
  const { server, engine } = createSshCommanderServer();
  const transport = new StdioServerTransport();

  const cleanup = () => {
    engine.disconnectAll();
    process.exit(0);
  };
  process.on('SIGINT', cleanup);
  process.on('SIGTERM', cleanup);

  await server.connect(transport);
}
