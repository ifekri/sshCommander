/**
 * SSH2 & SFTP Engine for SSH Commander.
 *
 * Features:
 * - Multi-stage diagnostic connection testing (validation -> TCP -> handshake/TOFU -> auth -> remote probe)
 * - Persistent pooled SSH2 connections with keepalive & automatic reconnect
 * - Clean command execution with cwd, env, timeout, optional PTY, and secret redaction
 * - Safe SFTP operations (read, atomic write with backup, surgical search/replace edit, list, stat, upload, download)
 */

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import ssh2Pkg from 'ssh2';
const { Client } = ssh2Pkg;
import { expandHome, inspectPrivateKeyFile } from './key-scanner.mjs';
import { redactSecrets, shellQuote, truncateOutput } from './guardrails.mjs';

const PROBE_SCRIPT = `
printf "__USER__=%s\\n" "$(whoami 2>/dev/null || id -un 2>/dev/null || echo unknown)"
printf "__UID__=%s\\n" "$(id -u 2>/dev/null || echo unknown)"
printf "__GROUPS__=%s\\n" "$(id -Gn 2>/dev/null || echo unknown)"
printf "__HOSTNAME__=%s\\n" "$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo unknown)"
printf "__OS__=%s\\n" "$( (. /etc/os-release 2>/dev/null && printf '%s' "$PRETTY_NAME") || uname -s 2>/dev/null || echo unknown )"
printf "__KERNEL__=%s\\n" "$(uname -sr 2>/dev/null || echo unknown)"
printf "__ARCH__=%s\\n" "$(uname -m 2>/dev/null || echo unknown)"
printf "__HOME__=%s\\n" "$HOME"
printf "__SHELL__=%s\\n" "$SHELL"
printf "__UPTIME__=%s\\n" "$(uptime -p 2>/dev/null || uptime 2>/dev/null | sed 's/^ *//' || echo unknown)"
printf "__CPUS__=%s\\n" "$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo unknown)"
printf "__MEM__=%s\\n" "$(free -h 2>/dev/null | awk '/^Mem:/ {print $3 " / " $2}' || echo unknown)"
printf "__DISK__=%s\\n" "$(df -h / 2>/dev/null | awk 'NR==2 {print $3 " / " $2 " (" $5 ")"}' || echo unknown)"
if [ "$(id -u 2>/dev/null)" = "0" ]; then
  printf "__PRIV__=root\\n"
elif sudo -n true 2>/dev/null; then
  printf "__PRIV__=passwordless-sudo\\n"
else
  printf "__PRIV__=standard-user\\n"
fi
`;

function parseProbeOutput(stdout) {
  const map = {};
  for (const line of String(stdout || '').split(/\r?\n/)) {
    const m = line.match(/^__([A-Z]+)__=(.*)$/);
    if (m) map[m[1]] = m[2].trim();
  }
  return {
    user: map.USER || 'unknown',
    uid: map.UID || 'unknown',
    groups: map.GROUPS || '',
    hostname: map.HOSTNAME || 'unknown',
    os: map.OS || 'unknown',
    kernel: map.KERNEL || 'unknown',
    arch: map.ARCH || 'unknown',
    home: map.HOME || '',
    shell: map.SHELL || '',
    uptime: map.UPTIME || 'unknown',
    cpus: map.CPUS || 'unknown',
    memory: map.MEM || 'unknown',
    diskRoot: map.DISK || 'unknown',
    privilege: map.PRIV || 'unknown',
  };
}

function measureTcpReachability(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    const socket = net.createConnection({ host, port });
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => {
      finish({ ok: true, latencyMs: Date.now() - started });
    });
    socket.once('timeout', () => {
      finish({
        ok: false,
        latencyMs: Date.now() - started,
        code: 'ETIMEDOUT',
        error: `TCP connection timed out after ${timeoutMs}ms`,
        hint: 'Verify the server IP/hostname, SSH port, and firewall rules (security group / UFW / iptables).',
      });
    });
    socket.once('error', (err) => {
      let hint = 'Verify host reachability and SSH port.';
      if (err.code === 'ECONNREFUSED') {
        hint = `Connection refused on port ${port}. Confirm sshd is running and listening on port ${port}.`;
      } else if (err.code === 'ENOTFOUND' || err.code === 'EAI_AGAIN') {
        hint = `Hostname "${host}" could not be resolved via DNS. Check the IP or domain spelling.`;
      } else if (err.code === 'EHOSTUNREACH' || err.code === 'ENETUNREACH') {
        hint = 'Network or host is unreachable. Check your internet/VPN connection and server routing.';
      }
      finish({
        ok: false,
        latencyMs: Date.now() - started,
        code: err.code || 'NET_ERR',
        error: err.message,
        hint,
      });
    });
  });
}

function buildSshConnectConfig(server, store, diagHooks = {}) {
  const timeoutMs = (server.connectTimeoutSec || 15) * 1000;
  const secrets = [];

  const cfg = {
    host: server.host,
    port: server.port,
    username: server.username,
    readyTimeout: timeoutMs,
    keepaliveInterval: 15000,
    keepaliveCountMax: 4,
    hostHash: 'sha256',
    hostVerifier: (hashedKey) => {
      // ssh2 passes hex string for sha256 when hostHash='sha256', convert to OpenSSH SHA256:base64
      const fp =
        typeof hashedKey === 'string' && /^[0-9a-f]{64}$/i.test(hashedKey)
          ? `SHA256:${Buffer.from(hashedKey, 'hex').toString('base64').replace(/=+$/, '')}`
          : `SHA256:${String(hashedKey)}`;

      if (diagHooks.onFingerprint) diagHooks.onFingerprint(fp);

      const policy = server.hostKeyPolicy || 'accept-new';
      if (policy === 'off') return true;

      const known = store.getKnownHost(server.host, server.port);
      if (!known) {
        if (policy === 'strict') {
          if (diagHooks.onHostKeyError) {
            diagHooks.onHostKeyError(
              `Host key ${fp} is not yet trusted (strict policy enabled). Switch policy to "accept-new" for initial trust.`,
            );
          }
          return false;
        }
        // accept-new (TOFU): trust and remember on first connection
        store.setKnownHost(server.host, server.port, fp);
        if (diagHooks.onHostKeyNew) diagHooks.onHostKeyNew(fp);
        return true;
      }

      if (known.fingerprint !== fp) {
        if (diagHooks.onHostKeyError) {
          diagHooks.onHostKeyError(
            `HOST KEY MISMATCH! Expected ${known.fingerprint} but server presented ${fp}. Possible MITM or server reinstall — clear known host only if you rebuilt the server.`,
          );
        }
        return false;
      }
      return true;
    },
  };

  if (server.authMethod === 'password') {
    if (!server.password) {
      throw new Error('Password authentication selected, but no password is stored.');
    }
    cfg.password = server.password;
    secrets.push(server.password);
  } else {
    const keyPath = path.resolve(expandHome(server.privateKeyPath || ''));
    if (!fs.existsSync(keyPath)) {
      throw new Error(`SSH private key file not found: ${keyPath}`);
    }
    cfg.privateKey = fs.readFileSync(keyPath);
    if (server.passphrase) {
      cfg.passphrase = server.passphrase;
      secrets.push(server.passphrase);
    }
  }

  return { cfg, secrets };
}

function classifySshError(err, server, hostKeyError) {
  if (hostKeyError) {
    return {
      error: hostKeyError,
      hint: 'Verify the server fingerprint out-of-band. If the server was legitimately rebuilt, reset its known host entry in SSH Commander.',
    };
  }
  const msg = String(err?.message || err || 'Unknown SSH error');
  if (/All configured authentication methods failed/i.test(msg)) {
    return {
      error: 'Authentication failed (all configured methods rejected by server).',
      hint:
        server.authMethod === 'key'
          ? `Ensure the public key (.pub) matching "${path.basename(server.privateKeyPath || '')}" is in ${server.username}'s ~/.ssh/authorized_keys, ~/.ssh is chmod 700, and authorized_keys is chmod 600.`
          : 'Verify the username and password, and confirm PasswordAuthentication is enabled in /etc/ssh/sshd_config.',
    };
  }
  if (/Cannot parse privateKey|Encrypted private|bad decrypt|passphrase/i.test(msg)) {
    return {
      error: `Private key error: ${msg}`,
      hint: 'This SSH key is passphrase-protected or in an unsupported format. Enter the correct passphrase or choose an unencrypted key.',
    };
  }
  if (/Timed out while waiting for handshake/i.test(msg)) {
    return {
      error: 'Timed out waiting for SSH handshake.',
      hint: `Port ${server.port} accepted TCP, but no SSH banner arrived. Confirm an SSH daemon (not HTTP/other service) is listening on port ${server.port}.`,
    };
  }
  return { error: msg, hint: 'Check host, port, username, and SSH daemon logs (/var/log/auth.log).' };
}

export class SshEngine {
  /**
   * @param {import('./store.mjs').ProfileStore} store
   */
  constructor(store) {
    this.store = store;
    /** @type {Map<string, { client: Client, sftpPromise: Promise<any> | null, configHash: string, connectedAt: number }>} */
    this.pool = new Map();
  }

  _hashServerConfig(server) {
    return crypto
      .createHash('sha256')
      .update(
        JSON.stringify([
          server.host,
          server.port,
          server.username,
          server.authMethod,
          server.privateKeyPath,
          Boolean(server.passphrase),
          Boolean(server.password),
          server.hostKeyPolicy,
        ]),
      )
      .digest('hex');
  }

  /**
   * Close and evict a pooled connection for a server ID.
   * @param {string} serverId
   */
  disconnect(serverId) {
    const entry = this.pool.get(serverId);
    if (entry) {
      this.pool.delete(serverId);
      try {
        entry.client.end();
        entry.client.destroy();
      } catch {
        // ignore
      }
    }
  }

  disconnectAll() {
    for (const id of [...this.pool.keys()]) {
      this.disconnect(id);
    }
  }

  /**
   * Get or establish a live pooled SSH2 client for a saved server.
   * @param {object} server
   * @returns {Promise<Client>}
   */
  async getClient(server) {
    const configHash = this._hashServerConfig(server);
    const existing = this.pool.get(server.id);
    if (existing && existing.configHash === configHash && existing.client._sock && !existing.client._sock.destroyed) {
      return existing.client;
    }
    if (existing) {
      this.disconnect(server.id);
    }

    let hostKeyError = null;
    const { cfg, secrets } = buildSshConnectConfig(server, this.store, {
      onHostKeyError: (msg) => {
        hostKeyError = msg;
      },
    });

    const client = new Client();
    await new Promise((resolve, reject) => {
      let done = false;
      const finish = (fn, val) => {
        if (done) return;
        done = true;
        fn(val);
      };

      client.once('ready', () => finish(resolve, client));
      client.once('error', (err) => {
        const info = classifySshError(err, server, hostKeyError);
        finish(reject, new Error(redactSecrets(`${info.error} (${info.hint})`, secrets)));
      });
      client.once('close', () => {
        if (this.pool.get(server.id)?.client === client) {
          this.pool.delete(server.id);
        }
        if (!done) {
          finish(reject, new Error(hostKeyError || 'SSH connection closed before ready.'));
        }
      });

      try {
        client.connect(cfg);
      } catch (err) {
        const info = classifySshError(err, server, hostKeyError);
        finish(reject, new Error(redactSecrets(`${info.error} (${info.hint})`, secrets)));
      }
    });

    this.pool.set(server.id, {
      client,
      sftpPromise: null,
      configHash,
      connectedAt: Date.now(),
    });
    return client;
  }

  /**
   * Get or create an SFTP subsystem channel on the pooled client.
   * @param {object} server
   */
  async getSftp(server) {
    const client = await this.getClient(server);
    const entry = this.pool.get(server.id);
    if (entry?.sftpPromise) {
      try {
        return await entry.sftpPromise;
      } catch {
        entry.sftpPromise = null;
      }
    }
    const promise = new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          if (entry) entry.sftpPromise = null;
          return reject(err);
        }
        sftp.once('close', () => {
          if (entry) entry.sftpPromise = null;
        });
        resolve(sftp);
      });
    });
    if (entry) entry.sftpPromise = promise;
    return promise;
  }

  /**
   * Run a full 5-stage diagnostic test on a server config (saved or unsaved).
   * Never mutates remote state.
   * @param {object} config
   */
  async testConnection(config) {
    const started = Date.now();
    const stages = [];
    const host = String(config.host || '').trim();
    const port = Number.parseInt(String(config.port ?? 22), 10);
    const username = String(config.username || '').trim();
    const authMethod = config.authMethod === 'password' ? 'password' : 'key';
    const timeoutMs = Math.min(30000, Math.max(3000, (Number(config.connectTimeoutSec) || 12) * 1000));

    const failResult = (error, hint) => ({
      ok: false,
      testedAt: new Date().toISOString(),
      totalLatencyMs: Date.now() - started,
      host,
      port,
      username,
      authMethod,
      stages,
      error,
      troubleshootingHint: hint,
    });

    // Stage 1: Input & Local Key Validation
    const s1Start = Date.now();
    if (!host || !username || !Number.isInteger(port) || port < 1 || port > 65535) {
      stages.push({
        id: 'validate',
        label: 'Input & Key Validation',
        status: 'fail',
        durationMs: Date.now() - s1Start,
        detail: 'Host, username, and valid port (1-65535) are required.',
      });
      return failResult(
        'Invalid connection parameters.',
        'Fill in Host/IP, Port (1-65535), and Username before testing.',
      );
    }

    let keyMeta = null;
    if (authMethod === 'key') {
      if (!config.privateKeyPath) {
        stages.push({
          id: 'validate',
          label: 'Input & Key Validation',
          status: 'fail',
          durationMs: Date.now() - s1Start,
          detail: 'No SSH private key selected.',
        });
        return failResult('No SSH private key selected.', 'Choose a discovered key from ~/.ssh or provide a key path.');
      }
      keyMeta = inspectPrivateKeyFile(config.privateKeyPath);
      if (!keyMeta.valid) {
        stages.push({
          id: 'validate',
          label: 'Input & Key Validation',
          status: 'fail',
          durationMs: Date.now() - s1Start,
          detail: keyMeta.error || 'Invalid key file.',
        });
        return failResult(
          `SSH key check failed: ${keyMeta.error}`,
          'Verify the key path points to a valid private key (not the .pub public key).',
        );
      }
      if (keyMeta.encrypted && !config.passphrase) {
        stages.push({
          id: 'validate',
          label: 'Input & Key Validation',
          status: 'fail',
          durationMs: Date.now() - s1Start,
          detail: `${keyMeta.name} (${keyMeta.keyType}) is passphrase-protected, but no passphrase was provided.`,
        });
        return failResult(
          'SSH private key requires a passphrase.',
          'Enter the key passphrase in the form and re-run the connection test.',
        );
      }
      stages.push({
        id: 'validate',
        label: 'Input & Key Validation',
        status: 'pass',
        durationMs: Date.now() - s1Start,
        detail: `Key ${keyMeta.name} (${keyMeta.keyType}, ${keyMeta.format}${keyMeta.encrypted ? ', encrypted' : ''}) verified`,
      });
    } else {
      if (!config.password) {
        stages.push({
          id: 'validate',
          label: 'Input & Key Validation',
          status: 'fail',
          durationMs: Date.now() - s1Start,
          detail: 'Password authentication selected without a password.',
        });
        return failResult('Password is required.', 'Enter the SSH password or switch to SSH Key authentication.');
      }
      stages.push({
        id: 'validate',
        label: 'Input & Key Validation',
        status: 'pass',
        durationMs: Date.now() - s1Start,
        detail: 'Host, port, username, and password parameters valid',
      });
    }

    // Stage 2: TCP Reachability
    const tcp = await measureTcpReachability(host, port, Math.min(timeoutMs, 8000));
    if (!tcp.ok) {
      stages.push({
        id: 'tcp',
        label: 'TCP Reachability',
        status: 'fail',
        durationMs: tcp.latencyMs,
        detail: `${tcp.code}: ${tcp.error}`,
      });
      return failResult(`Cannot reach ${host}:${port} (${tcp.error})`, tcp.hint);
    }
    stages.push({
      id: 'tcp',
      label: 'TCP Reachability',
      status: 'pass',
      durationMs: tcp.latencyMs,
      detail: `Connected to ${host}:${port} in ${tcp.latencyMs}ms`,
    });

    // Stage 3 & 4: SSH Handshake + Host Key Verification + Authentication
    const s3Start = Date.now();
    let hostFingerprint = null;
    let hostKeyNewlyTrusted = false;
    let hostKeyError = null;
    let serverBanner = null;
    let handshakeDone = false;

    const normalizedServer = {
      ...config,
      host,
      port,
      username,
      authMethod,
      connectTimeoutSec: Math.round(timeoutMs / 1000),
    };

    let cfg;
    let secrets = [];
    try {
      const built = buildSshConnectConfig(normalizedServer, this.store, {
        onFingerprint: (fp) => {
          hostFingerprint = fp;
        },
        onHostKeyNew: () => {
          hostKeyNewlyTrusted = true;
        },
        onHostKeyError: (msg) => {
          hostKeyError = msg;
        },
      });
      cfg = built.cfg;
      secrets = built.secrets;
    } catch (err) {
      stages.push({
        id: 'auth',
        label: 'SSH Handshake & Auth',
        status: 'fail',
        durationMs: Date.now() - s3Start,
        detail: err.message,
      });
      return failResult(err.message, 'Verify key file permissions and credentials.');
    }

    const client = new Client();
    const connectOutcome = await new Promise((resolve) => {
      let settled = false;
      const done = (val) => {
        if (settled) return;
        settled = true;
        resolve(val);
      };

      client.on('banner', (msg) => {
        serverBanner = String(msg || '').trim();
      });
      client.on('handshake', () => {
        handshakeDone = true;
      });
      client.once('ready', () => done({ ok: true }));
      client.once('error', (err) => done({ ok: false, err }));
      client.once('close', () => {
        if (!settled) done({ ok: false, err: new Error(hostKeyError || 'Connection closed during handshake') });
      });

      try {
        client.connect(cfg);
      } catch (err) {
        done({ ok: false, err });
      }
    });

    const authElapsed = Date.now() - s3Start;
    if (!connectOutcome.ok) {
      try {
        client.end();
        client.destroy();
      } catch {
        // ignore
      }
      const classified = classifySshError(connectOutcome.err, normalizedServer, hostKeyError);
      if (handshakeDone || hostFingerprint) {
        stages.push({
          id: 'handshake',
          label: 'SSH Handshake & Host Key',
          status: hostKeyError ? 'fail' : 'pass',
          durationMs: authElapsed,
          detail: hostKeyError
            ? hostKeyError
            : `Fingerprint ${hostFingerprint}${hostKeyNewlyTrusted ? ' (newly trusted via TOFU)' : ' (verified)'}`,
        });
      }
      stages.push({
        id: 'auth',
        label: 'SSH Authentication',
        status: 'fail',
        durationMs: authElapsed,
        detail: redactSecrets(classified.error, secrets),
      });
      return failResult(redactSecrets(classified.error, secrets), classified.hint);
    }

    stages.push({
      id: 'handshake',
      label: 'SSH Handshake & Host Key',
      status: 'pass',
      durationMs: Math.round(authElapsed / 2),
      detail: `Verified ${hostFingerprint || 'host key'}${hostKeyNewlyTrusted ? ' (newly trusted)' : ''}`,
    });
    stages.push({
      id: 'auth',
      label: 'SSH Authentication',
      status: 'pass',
      durationMs: authElapsed,
      detail: `Authenticated as ${username} via ${authMethod === 'key' ? `SSH key (${keyMeta?.name || 'key'})` : 'password'}`,
    });

    // Stage 5: Remote Shell & Environment Probe
    const s5Start = Date.now();
    let remoteInfo = null;
    try {
      const probe = await this._execOnClient(client, PROBE_SCRIPT, { timeoutSec: 10, maxOutputBytes: 16384 });
      remoteInfo = parseProbeOutput(probe.stdout);
      stages.push({
        id: 'probe',
        label: 'Remote Shell & System Probe',
        status: 'pass',
        durationMs: Date.now() - s5Start,
        detail: `${remoteInfo.user}@${remoteInfo.hostname} — ${remoteInfo.os} (${remoteInfo.privilege})`,
      });
    } catch (err) {
      stages.push({
        id: 'probe',
        label: 'Remote Shell & System Probe',
        status: 'warn',
        durationMs: Date.now() - s5Start,
        detail: `Authenticated, but shell probe returned: ${err.message}`,
      });
    } finally {
      try {
        client.end();
      } catch {
        // ignore
      }
    }

    const totalLatencyMs = Date.now() - started;
    const summary = {
      ok: true,
      testedAt: new Date().toISOString(),
      totalLatencyMs,
      tcpLatencyMs: tcp.latencyMs,
      host,
      port,
      username,
      authMethod,
      hostFingerprint,
      hostKeyNewlyTrusted,
      serverBanner,
      keyInfo: keyMeta ? { name: keyMeta.name, keyType: keyMeta.keyType, fingerprint: keyMeta.fingerprint } : null,
      stages,
      remoteInfo,
    };

    if (config.id) {
      this.store.recordTestResult(config.id, {
        ok: true,
        testedAt: summary.testedAt,
        totalLatencyMs,
        tcpLatencyMs: tcp.latencyMs,
        hostFingerprint,
        remoteInfo,
      });
    }

    return summary;
  }

  /**
   * Execute a command on an existing SSH2 client.
   */
  _execOnClient(client, command, { cwd = '', env = null, timeoutSec = 60, pty = false, maxOutputBytes = 65536 } = {}) {
    return new Promise((resolve, reject) => {
      const started = Date.now();
      let wrapped = command;
      const prefixes = [];
      if (env && typeof env === 'object') {
        for (const [k, v] of Object.entries(env)) {
          if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) {
            prefixes.push(`export ${k}=${shellQuote(String(v))}`);
          }
        }
      }
      if (cwd) {
        prefixes.push(`cd ${shellQuote(cwd)}`);
      }
      if (prefixes.length > 0) {
        wrapped = `${prefixes.join(' && ')} && ${command}`;
      }

      const execOpts = pty ? { pty: { term: 'xterm-256color', cols: 120, rows: 36 } } : {};
      client.exec(wrapped, execOpts, (err, stream) => {
        if (err) return reject(err);

        let stdout = '';
        let stderr = '';
        let timedOut = false;
        const maxCapture = Math.max(maxOutputBytes * 2, 262144);

        const timer = setTimeout(() => {
          timedOut = true;
          try {
            stream.signal?.('TERM');
            stream.close();
          } catch {
            // ignore
          }
        }, Math.min(600, Math.max(1, timeoutSec)) * 1000);

        stream.on('data', (chunk) => {
          if (stdout.length < maxCapture) stdout += chunk.toString('utf8');
        });
        stream.stderr.on('data', (chunk) => {
          if (stderr.length < maxCapture) stderr += chunk.toString('utf8');
        });

        stream.on('close', (code, signal) => {
          clearTimeout(timer);
          const outT = truncateOutput(stdout, maxOutputBytes);
          const errT = truncateOutput(stderr, Math.min(maxOutputBytes, 32768));
          resolve({
            stdout: outT.text,
            stderr: errT.text,
            exitCode: typeof code === 'number' ? code : timedOut ? 124 : null,
            signal: signal || (timedOut ? 'TIMEOUT' : null),
            timedOut,
            durationMs: Date.now() - started,
            truncated: outT.truncated || errT.truncated,
            originalStdoutBytes: outT.originalBytes,
            originalStderrBytes: errT.originalBytes,
          });
        });
      });
    });
  }

  /**
   * Execute a command on a configured server.
   */
  async exec(server, command, options = {}) {
    const client = await this.getClient(server);
    const effectiveCwd = options.cwd ?? server.defaultCwd ?? '';
    return this._execOnClient(client, command, { ...options, cwd: effectiveCwd });
  }

  /**
   * SFTP stat wrapper.
   */
  async statPath(server, remotePath) {
    const sftp = await this.getSftp(server);
    return new Promise((resolve, reject) => {
      sftp.stat(remotePath, (err, stats) => {
        if (err) {
          if (err.code === 2) return resolve({ exists: false, path: remotePath });
          return reject(err);
        }
        resolve({
          exists: true,
          path: remotePath,
          type: stats.isDirectory()
            ? 'directory'
            : stats.isSymbolicLink()
              ? 'symlink'
              : stats.isFile()
                ? 'file'
                : 'other',
          size: stats.size,
          modeOctal: (stats.mode & 0o7777).toString(8).padStart(4, '0'),
          uid: stats.uid,
          gid: stats.gid,
          mtime: new Date(stats.mtime * 1000).toISOString(),
        });
      });
    });
  }

  /**
   * SFTP list directory wrapper.
   */
  async listDir(server, remotePath) {
    const sftp = await this.getSftp(server);
    return new Promise((resolve, reject) => {
      sftp.readdir(remotePath, (err, list) => {
        if (err) return reject(err);
        const entries = list
          .map((item) => {
            const mode = item.attrs?.mode ?? 0;
            const isDir = (mode & 0o170000) === 0o040000;
            const isLink = (mode & 0o170000) === 0o120000;
            return {
              name: item.filename,
              type: isDir ? 'directory' : isLink ? 'symlink' : 'file',
              size: item.attrs?.size ?? 0,
              modeOctal: (mode & 0o7777).toString(8).padStart(4, '0'),
              uid: item.attrs?.uid,
              gid: item.attrs?.gid,
              mtime: item.attrs?.mtime ? new Date(item.attrs.mtime * 1000).toISOString() : null,
            };
          })
          .sort((a, b) => {
            if (a.type === 'directory' && b.type !== 'directory') return -1;
            if (a.type !== 'directory' && b.type === 'directory') return 1;
            return a.name.localeCompare(b.name);
          });
        resolve({ path: remotePath, count: entries.length, entries });
      });
    });
  }

  /**
   * SFTP read file with optional line range and binary guard.
   */
  async readFile(server, remotePath, { startLine, endLine, maxBytes = 131072 } = {}) {
    const sftp = await this.getSftp(server);
    const buf = await new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      const stream = sftp.createReadStream(remotePath, { autoClose: true });
      stream.on('data', (chunk) => {
        total += chunk.length;
        if (total <= maxBytes) {
          chunks.push(chunk);
        } else {
          const remaining = maxBytes - (total - chunk.length);
          if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
          stream.destroy();
        }
      });
      stream.on('error', reject);
      stream.on('close', () => resolve({ buffer: Buffer.concat(chunks), truncated: total > maxBytes, totalBytes: total }));
    });

    // Detect binary file (null byte in first 4KB)
    const sample = buf.buffer.subarray(0, 4096);
    if (sample.includes(0)) {
      return {
        path: remotePath,
        binary: true,
        sizeBytes: buf.totalBytes,
        content: `[Binary file (${buf.totalBytes} bytes) — use ssh_download_file or hex tools instead of text read]`,
      };
    }

    const fullText = buf.buffer.toString('utf8');
    const lines = fullText.split(/\r?\n/);
    const totalLines = lines.length;

    const from = Math.max(1, Number(startLine) || 1);
    const to = Math.min(totalLines, Number(endLine) || totalLines);
    const sliced = lines.slice(from - 1, to);

    return {
      path: remotePath,
      binary: false,
      totalLines,
      startLine: from,
      endLine: to,
      truncated: buf.truncated,
      content: sliced.map((line, i) => `${from + i}: ${line}`).join('\n'),
      rawContent: sliced.join('\n'),
    };
  }

  async _ensureRemoteDir(sftp, dirPath) {
    const parts = dirPath.split('/').filter(Boolean);
    let current = dirPath.startsWith('/') ? '' : '.';
    for (const part of parts) {
      current = current === '' ? `/${part}` : `${current}/${part}`;
      await new Promise((resolve) => {
        sftp.mkdir(current, () => resolve());
      });
    }
  }

  /**
   * Atomic SFTP write with optional backup and mode preservation.
   */
  async writeFile(server, remotePath, content, { mode, backup = false, createDirs = false } = {}) {
    const sftp = await this.getSftp(server);
    const dir = path.posix.dirname(remotePath);
    if (createDirs && dir && dir !== '.' && dir !== '/') {
      await this._ensureRemoteDir(sftp, dir);
    }

    // Inspect existing file for mode preservation and optional backup
    let existingStats = null;
    try {
      existingStats = await new Promise((resolve, reject) => {
        sftp.stat(remotePath, (err, stats) => (err ? reject(err) : resolve(stats)));
      });
    } catch {
      existingStats = null;
    }

    let backupPath = null;
    if (backup && existingStats) {
      const ts = new Date().toISOString().replace(/[:.]/g, '-');
      backupPath = `${remotePath}.agy-bak-${ts}`;
      const existingContent = await new Promise((resolve, reject) => {
        const chunks = [];
        const rs = sftp.createReadStream(remotePath);
        rs.on('data', (c) => chunks.push(c));
        rs.on('error', reject);
        rs.on('end', () => resolve(Buffer.concat(chunks)));
      });
      await new Promise((resolve, reject) => {
        const ws = sftp.createWriteStream(backupPath, { mode: existingStats.mode & 0o7777 });
        ws.on('error', reject);
        ws.on('close', resolve);
        ws.end(existingContent);
      });
    }

    const effectiveMode =
      mode !== undefined
        ? typeof mode === 'string'
          ? Number.parseInt(mode, 8)
          : mode
        : existingStats
          ? existingStats.mode & 0o7777
          : 0o644;

    const tmpPath = path.posix.join(dir, `.agy_write_${crypto.randomBytes(6).toString('hex')}.tmp`);
    const dataBuf = Buffer.from(String(content), 'utf8');

    try {
      await new Promise((resolve, reject) => {
        const ws = sftp.createWriteStream(tmpPath, { mode: effectiveMode });
        ws.on('error', reject);
        ws.on('close', resolve);
        ws.end(dataBuf);
      });

      // POSIX SFTP rename (OpenSSH supports posix-rename@openssh.com or unlink+rename fallback)
      await new Promise((resolve, reject) => {
        if (typeof sftp.ext_openssh_rename === 'function') {
          sftp.ext_openssh_rename(tmpPath, remotePath, (err) => {
            if (!err) return resolve();
            sftp.rename(tmpPath, remotePath, (err2) => {
              if (!err2) return resolve();
              // Fallback: overwrite directly and unlink temp
              const ws = sftp.createWriteStream(remotePath, { mode: effectiveMode });
              ws.on('error', reject);
              ws.on('close', () => sftp.unlink(tmpPath, () => resolve()));
              ws.end(dataBuf);
            });
          });
        } else {
          sftp.rename(tmpPath, remotePath, (err) => {
            if (!err) return resolve();
            const ws = sftp.createWriteStream(remotePath, { mode: effectiveMode });
            ws.on('error', reject);
            ws.on('close', () => sftp.unlink(tmpPath, () => resolve()));
            ws.end(dataBuf);
          });
        }
      });
    } catch (err) {
      // Always clean up temp file on error!
      await new Promise((resolve) => sftp.unlink(tmpPath, () => resolve()));
      throw err;
    }

    return {
      path: remotePath,
      bytesWritten: dataBuf.length,
      modeOctal: effectiveMode.toString(8).padStart(4, '0'),
      backupPath,
      existed: Boolean(existingStats),
    };
  }

  /**
   * Surgical search-and-replace edit on a remote file via SFTP.
   */
  async editFile(server, remotePath, edits, { backup = false } = {}) {
    const read = await this.readFile(server, remotePath, { maxBytes: 1024 * 1024 });
    if (read.binary) {
      throw new Error('Cannot perform text edit on a binary file.');
    }
    let text = read.rawContent;
    const summary = [];

    for (let i = 0; i < edits.length; i++) {
      const { target, replacement, replaceAll = false } = edits[i];
      if (!target) throw new Error(`Edit #${i + 1}: target string must not be empty.`);
      const occurrences = text.split(target).length - 1;
      if (occurrences === 0) {
        throw new Error(`Edit #${i + 1}: target text not found in ${remotePath}. No changes were written.`);
      }
      if (!replaceAll && occurrences > 1) {
        throw new Error(
          `Edit #${i + 1}: target matched ${occurrences} times in ${remotePath}. Provide more surrounding context or set replaceAll=true.`,
        );
      }
      text = replaceAll ? text.split(target).join(replacement) : text.replace(target, replacement);
      summary.push({ editIndex: i + 1, replacements: replaceAll ? occurrences : 1 });
    }

    const written = await this.writeFile(server, remotePath, text, { backup });
    return {
      ...written,
      editsApplied: summary,
    };
  }

  async uploadFile(server, localPath, remotePath, { createDirs = false } = {}) {
    const resolvedLocal = path.resolve(expandHome(localPath));
    if (!fs.existsSync(resolvedLocal)) {
      throw new Error(`Local file not found: ${resolvedLocal}`);
    }
    const sftp = await this.getSftp(server);
    const dir = path.posix.dirname(remotePath);
    if (createDirs && dir && dir !== '.' && dir !== '/') {
      await this._ensureRemoteDir(sftp, dir);
    }
    await new Promise((resolve, reject) => {
      sftp.fastPut(resolvedLocal, remotePath, (err) => (err ? reject(err) : resolve()));
    });
    const stat = fs.statSync(resolvedLocal);
    return { localPath: resolvedLocal, remotePath, bytesTransferred: stat.size };
  }

  async downloadFile(server, remotePath, localPath) {
    const resolvedLocal = path.resolve(expandHome(localPath));
    fs.mkdirSync(path.dirname(resolvedLocal), { recursive: true });
    const sftp = await this.getSftp(server);
    await new Promise((resolve, reject) => {
      sftp.fastGet(remotePath, resolvedLocal, (err) => (err ? reject(err) : resolve()));
    });
    const stat = fs.statSync(resolvedLocal);
    return { remotePath, localPath: resolvedLocal, bytesTransferred: stat.size };
  }

  async systemInfo(server) {
    const script = `
${PROBE_SCRIPT}
printf "__LOAD__=%s\\n" "$(cat /proc/loadavg 2>/dev/null | awk '{print $1, $2, $3}' || uptime 2>/dev/null | sed 's/.*load average://')"
printf "__TEMP_FILES__=%s\\n" "$(ls -1d /tmp/agy-ssh-* 2>/dev/null | tr '\\n' ',' | sed 's/,$//')"
printf "__FAILED_UNITS__=%s\\n" "$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\\n' ',' | sed 's/,$//' || echo n/a)"
`;
    const res = await this.exec(server, script, { cwd: '', timeoutSec: 15 });
    const base = parseProbeOutput(res.stdout);
    const extra = {};
    for (const line of res.stdout.split(/\r?\n/)) {
      const m = line.match(/^__([A-Z_]+)__=(.*)$/);
      if (m) extra[m[1]] = m[2].trim();
    }
    return {
      ...base,
      loadAvg: extra.LOAD || 'unknown',
      failedSystemdUnits: extra.FAILED_UNITS && extra.FAILED_UNITS !== 'n/a'
        ? extra.FAILED_UNITS.split(',').filter(Boolean)
        : [],
      leftoverTempPaths: extra.TEMP_FILES ? extra.TEMP_FILES.split(',').filter(Boolean) : [],
    };
  }

  async cleanupTemp(server, { dryRun = false } = {}) {
    const cmd = dryRun
      ? `ls -ld /tmp/agy-ssh-* 2>/dev/null || echo "__CLEAN__"`
      : `found=$(ls -1d /tmp/agy-ssh-* 2>/dev/null); if [ -n "$found" ]; then rm -rf -- /tmp/agy-ssh-* && printf "%s\\n" "$found"; else echo "__CLEAN__"; fi`;
    const res = await this.exec(server, cmd, { cwd: '', timeoutSec: 15 });
    const clean = res.stdout.trim() === '__CLEAN__' || !res.stdout.trim();
    return {
      dryRun,
      clean,
      items: clean ? [] : res.stdout.trim().split(/\r?\n/).filter(Boolean),
    };
  }
}
