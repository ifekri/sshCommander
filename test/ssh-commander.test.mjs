import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import ssh2Pkg from 'ssh2';
const { Server: Ssh2Server, utils: ssh2Utils } = ssh2Pkg;
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Client as McpClient } from '@modelcontextprotocol/sdk/client/index.js';

import { evaluateCommandSafety, isSensitiveConfigPath, redactSecrets, truncateOutput } from '../server/guardrails.mjs';
import { ProfileStore } from '../server/store.mjs';
import { inspectPrivateKeyFile, discoverLocalSshKeys } from '../server/key-scanner.mjs';
import { SshEngine } from '../server/ssh-engine.mjs';
import { createSshCommanderServer } from '../server/index.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('guardrails: hard-blocks catastrophic commands and gates dangerous operations', () => {
  assert.equal(evaluateCommandSafety('rm -rf /').allowed, false);
  assert.equal(evaluateCommandSafety('rm -rf /', true).allowed, false);
  assert.equal(evaluateCommandSafety(':(){ :|:& };:', true).allowed, false);

  assert.equal(evaluateCommandSafety('sudo reboot').allowed, false);
  assert.equal(evaluateCommandSafety('sudo reboot', true).allowed, true);

  assert.equal(evaluateCommandSafety('sudo ufw disable').allowed, false);
  assert.equal(evaluateCommandSafety('sudo ufw disable', true).allowed, true);

  const chmodWarn = evaluateCommandSafety('chmod 777 /var/www/app');
  assert.equal(chmodWarn.allowed, true);
  assert.ok(chmodWarn.warnings.some((w) => w.includes('777')));

  assert.equal(isSensitiveConfigPath('/etc/ssh/sshd_config'), true);
  assert.equal(isSensitiveConfigPath('/etc/nginx/nginx.conf'), true);
  assert.equal(isSensitiveConfigPath('/tmp/hello.txt'), false);

  const redacted = redactSecrets('err with SuperSecret123 and -----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----', ['SuperSecret123']);
  assert.ok(!redacted.includes('SuperSecret123'));
  assert.ok(redacted.includes('[REDACTED]'));
  assert.ok(redacted.includes('[REDACTED PRIVATE KEY]'));

  const trunc = truncateOutput('a'.repeat(5000), 1000);
  assert.equal(trunc.truncated, true);
  assert.ok(trunc.text.includes('truncated'));
});

test('ProfileStore: AES-256-GCM encryption, sanitization, TOFU known hosts, and audit log', () => {
  const dir = makeTempDir('ssh-cmd-store-');
  try {
    const store = new ProfileStore(dir);
    const saved = store.saveServer({
      name: 'prod-eu',
      host: '203.0.113.10',
      port: 2222,
      username: 'deploy',
      authMethod: 'key',
      privateKeyPath: '/fake/id_ed25519',
      passphrase: 'my-ultra-secret-passphrase',
      environment: 'production',
      setAsDefault: true,
    });

    // Public profile MUST NOT leak plaintext or ciphertext secrets
    assert.equal(saved.hasPassphrase, true);
    assert.equal('passphrase' in saved, false);
    assert.equal('encryptedPassphrase' in saved, false);

    // Internal resolve decrypts cleanly
    const internal = store.resolveServerInternal('prod-eu');
    assert.equal(internal.passphrase, 'my-ultra-secret-passphrase');
    assert.equal(internal.port, 2222);

    // Raw file on disk must not contain plaintext passphrase
    const diskText = fs.readFileSync(path.join(dir, 'profiles.json'), 'utf8');
    assert.ok(!diskText.includes('my-ultra-secret-passphrase'));

    // Known host TOFU
    store.setKnownHost('203.0.113.10', 2222, 'SHA256:abcdef123456');
    assert.equal(store.getKnownHost('203.0.113.10', 2222).fingerprint, 'SHA256:abcdef123456');
    store.clearKnownHost('203.0.113.10', 2222);
    assert.equal(store.getKnownHost('203.0.113.10', 2222), null);

    // Audit log
    store.appendAudit({ serverId: saved.id, serverName: saved.name, tool: 'ssh_exec', target: 'uptime', ok: true });
    assert.equal(store.getAuditLog(10).length, 1);
    store.clearAuditLog();
    assert.equal(store.getAuditLog(10).length, 0);

    // Delete
    store.deleteServer(saved.id);
    assert.equal(store.listServers().servers.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('key-scanner: detects PEM/PKCS8 private keys and encrypted keys without exposing content', () => {
  const dir = makeTempDir('ssh-cmd-keys-');
  try {
    const rsa = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    const plainKeyPath = path.join(dir, 'id_rsa');
    fs.writeFileSync(plainKeyPath, rsa.privateKey, 'utf8');

    const enc = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'secret' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    const encKeyPath = path.join(dir, 'id_encrypted');
    fs.writeFileSync(encKeyPath, enc.privateKey, 'utf8');

    fs.writeFileSync(path.join(dir, 'id_rsa.pub'), 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 test@local\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'not_a_key.txt'), 'hello world', 'utf8');

    const plainInfo = inspectPrivateKeyFile(plainKeyPath);
    assert.equal(plainInfo.valid, true);
    assert.equal(plainInfo.keyType, 'RSA');
    assert.equal(plainInfo.encrypted, false);
    assert.ok(plainInfo.fingerprint?.startsWith('SHA256:'));
    assert.equal(plainInfo.comment, 'test@local');

    const encInfo = inspectPrivateKeyFile(encKeyPath);
    assert.equal(encInfo.valid, true);
    assert.equal(encInfo.encrypted, true);

    const badInfo = inspectPrivateKeyFile(path.join(dir, 'not_a_key.txt'));
    assert.equal(badInfo.valid, false);

    const discovered = discoverLocalSshKeys([dir]);
    const foundInDir = discovered.keys.filter((k) => k.path.startsWith(dir));
    assert.equal(foundInDir.length, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('SshEngine: full 5-stage connection test, TOFU host key mismatch guard, and remote exec against live SSH2 server', async () => {
  const dir = makeTempDir('ssh-cmd-live-');
  const hostKey1 = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const hostKey2 = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const clientKey = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const clientKeyPath = path.join(dir, 'client_id_rsa');
  fs.writeFileSync(clientKeyPath, clientKey.privateKey, 'utf8');
  const parsedClientKey = ssh2Utils.parseKey(clientKey.privateKey);
  const allowedPubBlob = parsedClientKey.getPublicSSH();

  let activeHostKey = hostKey1.privateKey;
  const createMockSsh = (hostPrivateKey) =>
    new Ssh2Server({ hostKeys: [hostPrivateKey] }, (client) => {
      client.on('error', () => {
        // Expected when client disconnects on host key mismatch test
      });
      client
        .on('authentication', (ctx) => {
          if (ctx.method === 'publickey' && ctx.username === 'devops') {
            if (ctx.key.data.equals(allowedPubBlob)) {
              if (ctx.signature) {
                if (parsedClientKey.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true) {
                  return ctx.accept();
                }
                return ctx.reject();
              }
              return ctx.accept();
            }
          }
          ctx.reject(['publickey']);
        })
        .on('ready', () => {
          client.on('session', (accept) => {
            const session = accept();
            session.on('exec', (acceptExec, _rejectExec, info) => {
              const stream = acceptExec();
              if (info.command.includes('__HOSTNAME__')) {
                stream.write(
                  [
                    '__USER__=devops',
                    '__UID__=1000',
                    '__GROUPS__=devops sudo',
                    '__HOSTNAME__=mock-prod-01',
                    '__OS__=Ubuntu 24.04.1 LTS',
                    '__KERNEL__=Linux 6.8.0',
                    '__ARCH__=x86_64',
                    '__HOME__=/home/devops',
                    '__SHELL__=/bin/bash',
                    '__UPTIME__=up 14 days',
                    '__CPUS__=4',
                    '__MEM__=1.2Gi / 8.0Gi',
                    '__DISK__=12G / 80G (16%)',
                    '__PRIV__=passwordless-sudo',
                  ].join('\n') + '\n',
                );
                stream.exit(0);
                stream.end();
              } else {
                stream.write(`RAN: ${info.command}\n`);
                stream.exit(0);
                stream.end();
              }
            });
          });
        });
    });

  const sshServer1 = createMockSsh(activeHostKey);
  await new Promise((resolve) => sshServer1.listen(0, '127.0.0.1', resolve));
  const port = sshServer1.address().port;

  const store = new ProfileStore(dir);
  const engine = new SshEngine(store);

  try {
    const saved = store.saveServer({
      name: 'mock-server',
      host: '127.0.0.1',
      port,
      username: 'devops',
      authMethod: 'key',
      privateKeyPath: clientKeyPath,
      environment: 'staging',
      hostKeyPolicy: 'accept-new',
    });

    // 1. Full 5-stage diagnostic test
    const diag = await engine.testConnection(store.resolveServerInternal(saved.id));
    assert.equal(diag.ok, true, `Expected PASS, got error: ${diag.error}`);
    assert.equal(diag.stages.length, 5);
    assert.ok(diag.stages.every((s) => s.status === 'pass'));
    assert.equal(diag.remoteInfo.hostname, 'mock-prod-01');
    assert.equal(diag.remoteInfo.privilege, 'passwordless-sudo');
    assert.ok(diag.hostFingerprint.startsWith('SHA256:'));
    assert.equal(diag.hostKeyNewlyTrusted, true);

    // 2. Pooled command execution
    const execRes = await engine.exec(store.resolveServerInternal(saved.id), 'echo hello-ssh');
    assert.equal(execRes.exitCode, 0);
    assert.ok(execRes.stdout.includes('echo hello-ssh'));
    engine.disconnectAll();

    // 3. Verify TOFU host key mismatch detection when server key changes
    await new Promise((resolve) => sshServer1.close(resolve));
    const sshServer2 = createMockSsh(hostKey2.privateKey);
    await new Promise((resolve) => sshServer2.listen(port, '127.0.0.1', resolve));
    try {
      const mismatch = await engine.testConnection(store.resolveServerInternal(saved.id));
      assert.equal(mismatch.ok, false);
      assert.ok(mismatch.error.includes('HOST KEY MISMATCH'));
    } finally {
      await new Promise((resolve) => sshServer2.close(resolve));
    }
  } finally {
    engine.disconnectAll();
    try {
      sshServer1.close();
    } catch {
      // already closed
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('MCP Server: registers UI resource, entrypoints, model tools, and app-only tools cleanly', async () => {
  const dir = makeTempDir('ssh-cmd-mcp-');
  const { server, engine } = createSshCommanderServer({ dataDir: dir });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new McpClient({ name: 'test-client', version: '1.0.0' });

  try {
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    const toolsRes = await client.listTools();
    const byName = new Map(toolsRes.tools.map((t) => [t.name, t]));

    // Verify key model-facing tools exist
    for (const expected of [
      'ssh_open_manager',
      'ssh_list_servers',
      'ssh_test_connection',
      'ssh_exec',
      'ssh_read_file',
      'ssh_write_file',
      'ssh_edit_file',
      'ssh_list_dir',
      'ssh_stat_path',
      'ssh_upload_file',
      'ssh_download_file',
      'ssh_system_info',
      'ssh_cleanup_temp',
    ]) {
      assert.ok(byName.has(expected), `Missing expected tool: ${expected}`);
    }

    // Verify MCP App UI metadata & entrypoints on ssh_open_manager
    const openMgr = byName.get('ssh_open_manager');
    assert.equal(openMgr._meta?.ui?.resourceUri, 'ui://ssh-commander/app.html');
    const entrypoints = openMgr._meta?.['com.google.antigravity/ui']?.entrypoints || [];
    assert.ok(entrypoints.some((e) => e.type === 'aux_pane'));
    assert.ok(entrypoints.some((e) => e.type === 'global'));

    // Verify app-only tools have visibility: ['app']
    for (const appTool of ['app_get_state', 'app_save_server', 'app_test_server', 'app_list_local_keys']) {
      const t = byName.get(appTool);
      assert.ok(t, `Missing app tool: ${appTool}`);
      assert.deepEqual(t._meta?.ui?.visibility, ['app']);
    }

    // Verify UI resource serves self-contained bundled HTML
    const resourcesRes = await client.listResources();
    const uiRes = resourcesRes.resources.find((r) => r.uri === 'ui://ssh-commander/app.html');
    assert.ok(uiRes, 'UI resource not registered');
    assert.equal(uiRes.mimeType, 'text/html;profile=mcp-app');

    const readRes = await client.readResource({ uri: 'ui://ssh-commander/app.html' });
    const html = readRes.contents[0]?.text || '';
    assert.ok(html.includes('<!doctype html>'));
    assert.ok(html.includes('SSH Commander'));
    assert.ok(!html.includes('/*__INLINE_JS__*/'), 'UI JS bundle must be inlined');

    // Verify ssh_open_manager works with empty {} arguments (entrypoint contract!)
    const openCall = await client.callTool({ name: 'ssh_open_manager', arguments: {} });
    assert.equal(openCall.isError, undefined);
    assert.ok(openCall.structuredContent);
    assert.ok(Array.isArray(openCall.structuredContent.servers));

    // Verify guardrail blocks catastrophic ssh_exec cleanly
    const blockedCall = await client.callTool({
      name: 'ssh_exec',
      arguments: { command: 'rm -rf /' },
    });
    assert.equal(blockedCall.isError, true);
    assert.ok(blockedCall.content[0].text.includes('BLOCKED BY SAFETY GUARDRAIL'));
  } finally {
    await client.close();
    await server.close();
    engine.disconnectAll();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
