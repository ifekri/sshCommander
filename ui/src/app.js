import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const app = new App({ name: 'SSH Commander', version: '1.0.0' }, {});

const state = {
  view: 'servers', // 'servers' | 'add' | 'audit'
  servers: [],
  defaultServerId: null,
  sshDir: '',
  localKeys: [],
  sshConfigHosts: [],
  auditLog: [],
  hostCaps: {},
  busy: false,
  testingId: null,
  toast: null, // { kind: 'info'|'success'|'error', text: string }
  testResult: null,
  customKeyCheck: null,
  form: createEmptyForm(),
};

function createEmptyForm(prefill = null) {
  return {
    id: '',
    name: prefill?.name || '',
    host: prefill?.host || '',
    port: prefill?.port || 22,
    username: prefill?.username || 'root',
    authMethod: 'key',
    privateKeyPath: '',
    passphrase: '',
    hasPassphrase: false,
    clearPassphrase: false,
    password: '',
    hasPassword: false,
    clearPassword: false,
    environment: 'production',
    defaultCwd: '',
    connectTimeoutSec: 15,
    hostKeyPolicy: 'accept-new',
    notes: '',
    setAsDefault: true,
  };
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function showToast(kind, text) {
  state.toast = { kind, text };
  render();
}

function applyServerState(payload) {
  if (!payload || typeof payload !== 'object') return;
  if (Array.isArray(payload.servers)) state.servers = payload.servers;
  if ('defaultServerId' in payload) state.defaultServerId = payload.defaultServerId;
  if (typeof payload.sshDir === 'string') state.sshDir = payload.sshDir;
  if (Array.isArray(payload.localKeys)) state.localKeys = payload.localKeys;
  if (Array.isArray(payload.sshConfigHosts)) state.sshConfigHosts = payload.sshConfigHosts;
  if (Array.isArray(payload.auditLog)) state.auditLog = payload.auditLog;

  if (payload.latestTestResult) {
    state.testResult = payload.latestTestResult;
  }
  if (payload.prefill) {
    state.form = createEmptyForm(payload.prefill);
    if (!state.form.privateKeyPath && state.localKeys.length > 0) {
      state.form.privateKeyPath = state.localKeys[0].path;
    }
    state.view = 'add';
  } else if (payload.initialView) {
    state.view = payload.initialView;
    if (state.view === 'add' && !state.form.privateKeyPath && state.localKeys.length > 0) {
      state.form.privateKeyPath = state.localKeys[0].path;
    }
  } else if (state.servers.length === 0 && state.view === 'servers' && !state.testResult) {
    // Guide first-time users directly to add form if no servers exist
    state.view = 'add';
    if (!state.form.privateKeyPath && state.localKeys.length > 0) {
      state.form.privateKeyPath = state.localKeys[0].path;
    }
  }
}

async function callTool(name, args = {}) {
  const res = await app.callServerTool({ name, arguments: args });
  if (res?.isError) {
    const errText = res.content?.map((c) => c.text).join(' ') || 'Operation failed.';
    throw new Error(errText);
  }
  return res?.structuredContent || {};
}

async function refreshState() {
  try {
    const data = await callTool('app_get_state', {});
    applyServerState(data);
    render();
  } catch (err) {
    showToast('error', `Failed to load state: ${err.message}`);
  }
}

function startAddServer(prefill = null) {
  state.form = createEmptyForm(prefill);
  if (!state.form.privateKeyPath && state.localKeys.length > 0) {
    state.form.privateKeyPath = state.localKeys[0].path;
  }
  state.form.setAsDefault = state.servers.length === 0;
  state.testResult = null;
  state.customKeyCheck = null;
  state.toast = null;
  state.view = 'add';
  render();
}

function startEditServer(id) {
  const srv = state.servers.find((s) => s.id === id);
  if (!srv) return;
  state.form = {
    id: srv.id,
    name: srv.name,
    host: srv.host,
    port: srv.port,
    username: srv.username,
    authMethod: srv.authMethod || 'key',
    privateKeyPath: srv.privateKeyPath || '',
    passphrase: '',
    hasPassphrase: Boolean(srv.hasPassphrase),
    clearPassphrase: false,
    password: '',
    hasPassword: Boolean(srv.hasPassword),
    clearPassword: false,
    environment: srv.environment || 'production',
    defaultCwd: srv.defaultCwd || '',
    connectTimeoutSec: srv.connectTimeoutSec || 15,
    hostKeyPolicy: srv.hostKeyPolicy || 'accept-new',
    notes: srv.notes || '',
    setAsDefault: Boolean(srv.isDefault),
  };
  state.testResult = null;
  state.customKeyCheck = null;
  state.toast = null;
  state.view = 'add';
  render();
}

function applySshConfigHost(idx) {
  const item = state.sshConfigHosts[idx];
  if (!item) return;
  state.form.name = item.alias || state.form.name;
  state.form.host = item.host || state.form.host;
  state.form.port = item.port || 22;
  if (item.username) state.form.username = item.username;
  if (item.privateKeyPath) {
    state.form.authMethod = 'key';
    state.form.privateKeyPath = item.privateKeyPath;
  }
  showToast('info', `Imported settings from ~/.ssh/config entry "${item.alias}". Run Test Connection to verify.`);
}

async function handleRescanKeys() {
  state.busy = true;
  render();
  try {
    const res = await callTool('app_list_local_keys', {
      inspect_path: state.form.privateKeyPath || undefined,
    });
    state.localKeys = res.localKeys || [];
    state.sshDir = res.sshDir || state.sshDir;
    state.customKeyCheck = res.inspected || null;
    showToast('info', `Scanned ${state.sshDir}: found ${state.localKeys.length} SSH private key(s).`);
  } catch (err) {
    showToast('error', err.message);
  } finally {
    state.busy = false;
    render();
  }
}

async function handleVerifyCustomKey() {
  const keyPath = state.form.privateKeyPath.trim();
  if (!keyPath) {
    showToast('error', 'Enter a private key path to verify.');
    return;
  }
  state.busy = true;
  render();
  try {
    const res = await callTool('app_list_local_keys', { inspect_path: keyPath });
    state.customKeyCheck = res.inspected;
    if (res.inspected?.valid) {
      showToast(
        'success',
        `Valid ${res.inspected.keyType} (${res.inspected.format}) key${res.inspected.encrypted ? ' — passphrase required' : ''}.`,
      );
    } else {
      showToast('error', res.inspected?.error || 'Key validation failed.');
    }
  } catch (err) {
    showToast('error', err.message);
  } finally {
    state.busy = false;
    render();
  }
}

async function handleTestDraft() {
  const f = state.form;
  if (!f.host.trim() || !f.username.trim()) {
    showToast('error', 'Please enter Host/IP and Username before testing.');
    return;
  }
  state.busy = true;
  state.testingId = f.id || 'draft';
  state.toast = null;
  render();
  try {
    const payload = {
      id: f.id || undefined,
      host: f.host.trim(),
      port: Number.parseInt(String(f.port), 10) || 22,
      username: f.username.trim(),
      authMethod: f.authMethod,
      privateKeyPath: f.authMethod === 'key' ? f.privateKeyPath.trim() : undefined,
      passphrase: f.passphrase || undefined,
      password: f.password || undefined,
      connectTimeoutSec: Number.parseInt(String(f.connectTimeoutSec), 10) || 15,
      hostKeyPolicy: f.hostKeyPolicy,
    };
    const res = await callTool('app_test_server', payload);
    state.testResult = res.testResult;
    if (res.state) applyServerState({ ...res.state, initialView: state.view });
  } catch (err) {
    showToast('error', err.message);
  } finally {
    state.busy = false;
    state.testingId = null;
    render();
  }
}

async function handleSaveForm() {
  const f = state.form;
  if (!f.host.trim() || !f.username.trim()) {
    showToast('error', 'Host/IP and Username are required.');
    return;
  }
  const name = f.name.trim() || `${f.username.trim()}@${f.host.trim()}`;
  state.busy = true;
  render();
  try {
    const res = await callTool('app_save_server', {
      id: f.id || undefined,
      name,
      host: f.host.trim(),
      port: Number.parseInt(String(f.port), 10) || 22,
      username: f.username.trim(),
      authMethod: f.authMethod,
      privateKeyPath: f.authMethod === 'key' ? f.privateKeyPath.trim() : undefined,
      passphrase: f.passphrase || undefined,
      clearPassphrase: f.clearPassphrase || undefined,
      password: f.password || undefined,
      clearPassword: f.clearPassword || undefined,
      environment: f.environment,
      defaultCwd: f.defaultCwd.trim() || undefined,
      connectTimeoutSec: Number.parseInt(String(f.connectTimeoutSec), 10) || 15,
      hostKeyPolicy: f.hostKeyPolicy,
      notes: f.notes.trim() || undefined,
      setAsDefault: Boolean(f.setAsDefault),
    });
    if (res.state) applyServerState({ ...res.state, initialView: 'servers' });
    state.view = 'servers';
    showToast('success', `Saved server "${res.saved?.name || name}". Models can now connect to it in any chat.`);
  } catch (err) {
    showToast('error', err.message);
  } finally {
    state.busy = false;
    render();
  }
}

async function handleTestSaved(id) {
  state.busy = true;
  state.testingId = id;
  state.toast = null;
  render();
  try {
    const res = await callTool('app_test_server', { id });
    state.testResult = res.testResult;
    if (res.state) applyServerState({ ...res.state, initialView: 'servers' });
  } catch (err) {
    showToast('error', err.message);
  } finally {
    state.busy = false;
    state.testingId = null;
    render();
  }
}

async function handleSetDefault(id) {
  try {
    const res = await callTool('app_set_default_server', { id });
    if (res.state) applyServerState({ ...res.state, initialView: 'servers' });
    showToast('success', 'Default SSH server updated.');
  } catch (err) {
    showToast('error', err.message);
  }
}

async function handleDeleteServer(id, name) {
  try {
    const res = await callTool('app_delete_server', { id });
    if (res.state) applyServerState({ ...res.state, initialView: 'servers' });
    showToast('info', `Removed server "${name}".`);
  } catch (err) {
    showToast('error', err.message);
  }
}

async function handleResetFingerprint(host, port) {
  try {
    await callTool('app_reset_known_host', { host, port });
    showToast('info', `Cleared saved host fingerprint for ${host}:${port}. Re-run Test Connection to trust the new key.`);
  } catch (err) {
    showToast('error', err.message);
  }
}

async function handleClearAudit() {
  try {
    const res = await callTool('app_clear_audit_log', {});
    if (res.state) applyServerState({ ...res.state, initialView: 'audit' });
    showToast('info', 'Audit log cleared.');
  } catch (err) {
    showToast('error', err.message);
  }
}

async function handleUseInChat(srv) {
  if (!state.hostCaps?.message) return;
  try {
    await app.sendMessage({
      role: 'user',
      content: [
        {
          type: 'text',
          text: `Use SSH server "${srv.name}" (${srv.username}@${srv.host}:${srv.port}, ${srv.environment}) for my requests. First check system health with ssh_system_info and let me know you are connected.`,
        },
      ],
    });
    showToast('success', `Sent connection handoff for "${srv.name}" to the chat.`);
  } catch (err) {
    showToast('error', `Could not message chat: ${err.message}`);
  }
}

function renderTestPanel(res) {
  if (!res) return '';
  const cls = res.ok ? 'pass' : 'fail';
  const stageIcon = (s) => (s === 'pass' ? '✓' : s === 'warn' ? '!' : '✕');
  const isMismatch = String(res.error || '').includes('HOST KEY MISMATCH');

  return `
    <div class="test-panel ${cls}">
      <div class="test-banner">
        <div class="test-title">
          <span>${res.ok ? '✓ Connection Verified' : '✕ Connection Test Failed'}</span>
          <span class="badge ${res.ok ? 'badge-pass' : 'badge-fail'}">${res.totalLatencyMs} ms</span>
          ${res.tcpLatencyMs != null ? `<span class="badge">TCP ${res.tcpLatencyMs} ms</span>` : ''}
        </div>
        <div class="mono" style="font-size:11.5px;color:var(--text-2);">
          ${escapeHtml(res.username)}@${escapeHtml(res.host)}:${escapeHtml(res.port)}
        </div>
      </div>

      <div class="test-body">
        <div class="stage-list">
          ${(res.stages || [])
            .map(
              (st) => `
            <div class="stage-row">
              <div class="stage-left">
                <span class="stage-dot ${escapeHtml(st.status)}">${stageIcon(st.status)}</span>
                <div>
                  <div class="stage-label">${escapeHtml(st.label)}</div>
                  <div class="stage-detail">${escapeHtml(st.detail)}</div>
                </div>
              </div>
              <div class="stage-time">${st.durationMs}ms</div>
            </div>
          `,
            )
            .join('')}
        </div>

        ${
          res.remoteInfo
            ? `
          <div>
            <div style="font-size:11px;font-weight:700;color:var(--text-2);margin-bottom:6px;text-transform:uppercase;letter-spacing:0.04em;">
              Remote Server Telemetry
            </div>
            <div class="telemetry-grid">
              <div class="telemetry-item">
                <div class="telemetry-key">Hostname</div>
                <div class="telemetry-val">${escapeHtml(res.remoteInfo.hostname)}</div>
              </div>
              <div class="telemetry-item">
                <div class="telemetry-key">User &amp; Privilege</div>
                <div class="telemetry-val">${escapeHtml(res.remoteInfo.user)} (${escapeHtml(res.remoteInfo.privilege)})</div>
              </div>
              <div class="telemetry-item">
                <div class="telemetry-key">Operating System</div>
                <div class="telemetry-val">${escapeHtml(res.remoteInfo.os)}</div>
              </div>
              <div class="telemetry-item">
                <div class="telemetry-key">Kernel &amp; Arch</div>
                <div class="telemetry-val">${escapeHtml(res.remoteInfo.kernel)} (${escapeHtml(res.remoteInfo.arch)})</div>
              </div>
              <div class="telemetry-item">
                <div class="telemetry-key">CPU &amp; Memory</div>
                <div class="telemetry-val">${escapeHtml(res.remoteInfo.cpus)} vCPU · ${escapeHtml(res.remoteInfo.memory)}</div>
              </div>
              <div class="telemetry-item">
                <div class="telemetry-key">Root Disk (/)</div>
                <div class="telemetry-val">${escapeHtml(res.remoteInfo.diskRoot)}</div>
              </div>
              <div class="telemetry-item">
                <div class="telemetry-key">Uptime</div>
                <div class="telemetry-val">${escapeHtml(res.remoteInfo.uptime)}</div>
              </div>
              <div class="telemetry-item">
                <div class="telemetry-key">Host Fingerprint</div>
                <div class="telemetry-val" title="${escapeHtml(res.hostFingerprint || '')}">${escapeHtml(res.hostFingerprint || 'n/a')}</div>
              </div>
            </div>
          </div>
        `
            : ''
        }

        ${
          !res.ok
            ? `
          <div class="hint-box">
            <strong>Troubleshooting Hint:</strong> ${escapeHtml(res.troubleshootingHint || res.error)}
            ${
              isMismatch
                ? `<div style="margin-top:8px;"><button class="btn btn-sm btn-danger" data-action="reset-fp" data-host="${escapeHtml(res.host)}" data-port="${escapeHtml(res.port)}">Reset Saved Fingerprint for ${escapeHtml(res.host)}:${escapeHtml(res.port)}</button></div>`
                : ''
            }
          </div>
        `
            : ''
        }
      </div>
    </div>
  `;
}

function renderServersView() {
  if (state.servers.length === 0) {
    return `
      <div class="section">
        <div class="empty-state">
          <h3>No SSH servers configured yet</h3>
          <p>Add your server IP/port, select an existing SSH key from your machine, and verify the connection. Once saved, AI models can operate on your server in any chat.</p>
          <button class="btn btn-primary" data-action="go-add">+ Add SSH Server</button>
        </div>
        ${renderTestPanel(state.testResult)}
      </div>
    `;
  }

  const envBadge = (env) => {
    if (env === 'production') return 'badge-prod';
    if (env === 'staging') return 'badge-staging';
    return 'badge-dev';
  };

  return `
    <div class="section">
      ${state.servers
        .map((srv) => {
          const isTesting = state.testingId === srv.id;
          const keyLabel =
            srv.authMethod === 'password'
              ? 'Password (encrypted)'
              : `SSH Key: ${srv.privateKeyPath.split(/[/\\]/).pop() || 'custom'}`;
          const lt = srv.lastTest;
          return `
            <div class="card server-card ${srv.isDefault ? 'is-default' : ''}">
              <div class="server-top">
                <div>
                  <div class="server-name-row">
                    <span class="server-name">${escapeHtml(srv.name)}</span>
                    ${srv.isDefault ? '<span class="badge badge-default">Default</span>' : ''}
                    <span class="badge ${envBadge(srv.environment)}">${escapeHtml(srv.environment)}</span>
                    ${
                      lt
                        ? `<span class="badge ${lt.ok ? 'badge-pass' : 'badge-fail'}">${lt.ok ? `Verified · ${lt.totalLatencyMs}ms` : 'Last Test Failed'}</span>`
                        : '<span class="badge">Untested</span>'
                    }
                  </div>
                  <div class="server-endpoint">${escapeHtml(srv.username)}@${escapeHtml(srv.host)}:${escapeHtml(srv.port)}</div>
                </div>
                <div class="server-actions">
                  <button class="btn btn-sm btn-success" data-action="test-saved" data-id="${escapeHtml(srv.id)}" ${state.busy ? 'disabled' : ''}>
                    ${isTesting ? '<span class="spinner"></span> Testing...' : 'Test Connection'}
                  </button>
                  ${
                    state.hostCaps?.message
                      ? `<button class="btn btn-sm btn-primary" data-action="use-in-chat" data-id="${escapeHtml(srv.id)}">Use in Chat</button>`
                      : ''
                  }
                  ${
                    !srv.isDefault
                      ? `<button class="btn btn-sm" data-action="set-default" data-id="${escapeHtml(srv.id)}">Set Default</button>`
                      : ''
                  }
                  <button class="btn btn-sm" data-action="edit" data-id="${escapeHtml(srv.id)}">Edit</button>
                  <button class="btn btn-sm btn-danger" data-action="delete" data-id="${escapeHtml(srv.id)}" data-name="${escapeHtml(srv.name)}">Delete</button>
                </div>
              </div>
              <div class="server-meta">
                <span>Auth: <strong class="mono">${escapeHtml(keyLabel)}</strong></span>
                <span>Host Key: <strong>${escapeHtml(srv.hostKeyPolicy)}</strong></span>
                ${srv.defaultCwd ? `<span>CWD: <strong class="mono">${escapeHtml(srv.defaultCwd)}</strong></span>` : ''}
                ${lt?.remoteInfo?.os ? `<span>OS: <strong>${escapeHtml(lt.remoteInfo.os)}</strong> (${escapeHtml(lt.remoteInfo.privilege)})</span>` : ''}
              </div>
              ${srv.notes ? `<div style="font-size:11.5px;color:var(--text-2);">Note: ${escapeHtml(srv.notes)}</div>` : ''}
            </div>
          `;
        })
        .join('')}

      ${renderTestPanel(state.testResult)}
    </div>
  `;
}

function renderAddEditView() {
  const f = state.form;
  const isEditing = Boolean(f.id);
  const selectedKeyMeta = state.localKeys.find(
    (k) => k.path.toLowerCase() === (f.privateKeyPath || '').trim().toLowerCase(),
  );
  const keyLooksEncrypted = selectedKeyMeta?.encrypted || state.customKeyCheck?.encrypted || f.hasPassphrase;

  return `
    <div class="section">
      <div class="card">
        <div class="row-between" style="margin-bottom:12px;">
          <div>
            <strong style="font-size:14px;">${isEditing ? `Edit Server: ${escapeHtml(f.name)}` : 'Connect New SSH Server'}</strong>
            <div style="font-size:11.5px;color:var(--text-2);">Enter server IP/port, pick an SSH key from your system, and run a live connection test before saving.</div>
          </div>
          ${
            state.servers.length > 0
              ? `<button class="btn btn-sm" data-action="go-servers">← Back to Servers</button>`
              : ''
          }
        </div>

        ${
          !isEditing && state.sshConfigHosts.length > 0
            ? `
          <div style="margin-bottom:12px;padding:9px 11px;background:var(--bg-1);border:1px solid var(--border-1);border-radius:var(--radius-sm);">
            <div style="font-size:11px;font-weight:600;color:var(--text-2);">Quick Import from ~/.ssh/config:</div>
            <div class="import-strip">
              ${state.sshConfigHosts
                .map(
                  (h, i) =>
                    `<button type="button" class="import-chip" data-action="import-host" data-idx="${i}">${escapeHtml(h.alias)} (${escapeHtml(h.host)}:${h.port})</button>`,
                )
                .join('')}
            </div>
          </div>
        `
            : ''
        }

        <div class="form-grid">
          <div class="field">
            <label for="f-name">Profile Name / Alias</label>
            <input id="f-name" type="text" placeholder="e.g. prod-eu, main-vps" value="${escapeHtml(f.name)}" data-field="name" />
          </div>

          <div class="field">
            <label for="f-env">Environment (Safety Level)</label>
            <select id="f-env" data-field="environment">
              <option value="production" ${f.environment === 'production' ? 'selected' : ''}>Production (Strictest Caution)</option>
              <option value="staging" ${f.environment === 'staging' ? 'selected' : ''}>Staging</option>
              <option value="development" ${f.environment === 'development' ? 'selected' : ''}>Development</option>
              <option value="lab" ${f.environment === 'lab' ? 'selected' : ''}>Lab / Sandbox</option>
            </select>
          </div>

          <div class="field">
            <label for="f-host">Server IP or Hostname *</label>
            <input id="f-host" class="mono" type="text" placeholder="e.g. 203.0.113.10 or srv.example.com" value="${escapeHtml(f.host)}" data-field="host" />
          </div>

          <div class="field">
            <label for="f-port">SSH Port *</label>
            <input id="f-port" class="mono" type="number" min="1" max="65535" value="${escapeHtml(f.port)}" data-field="port" />
          </div>

          <div class="field">
            <label for="f-user">Username *</label>
            <input id="f-user" class="mono" type="text" placeholder="root, ubuntu, deploy..." value="${escapeHtml(f.username)}" data-field="username" />
          </div>

          <div class="field">
            <label>Authentication Method</label>
            <div class="segmented">
              <button type="button" class="${f.authMethod === 'key' ? 'active' : ''}" data-action="set-auth" data-val="key">SSH Key</button>
              <button type="button" class="${f.authMethod === 'password' ? 'active' : ''}" data-action="set-auth" data-val="password">Password</button>
            </div>
          </div>

          ${
            f.authMethod === 'key'
              ? `
            <div class="field full">
              <label>
                <span>Select Existing SSH Key on System (${escapeHtml(state.sshDir || '~/.ssh')})</span>
                <button type="button" class="btn btn-sm" data-action="rescan-keys" ${state.busy ? 'disabled' : ''}>↻ Rescan Keys</button>
              </label>

              ${
                state.localKeys.length > 0
                  ? `
                <div class="key-list">
                  ${state.localKeys
                    .map((k) => {
                      const isSel = k.path.toLowerCase() === (f.privateKeyPath || '').trim().toLowerCase();
                      return `
                        <button type="button" class="key-card ${isSel ? 'selected' : ''}" data-action="pick-key" data-path="${escapeHtml(k.path)}">
                          <div class="key-card-head">
                            <span class="key-name">${escapeHtml(k.name)}</span>
                            <span class="badge">${escapeHtml(k.keyType)}${k.encrypted ? ' 🔒' : ''}</span>
                          </div>
                          <div class="key-sub" title="${escapeHtml(k.fingerprint || k.path)}">
                            ${escapeHtml(k.comment || k.fingerprint || k.format)}
                          </div>
                        </button>
                      `;
                    })
                    .join('')}
                </div>
              `
                  : `<div class="field-hint">No private keys auto-discovered in ${escapeHtml(state.sshDir || '~/.ssh')}. Enter a custom key file path below.</div>`
              }
            </div>

            <div class="field full">
              <label for="f-keypath">
                <span>Selected / Custom Private Key File Path *</span>
                <button type="button" class="btn btn-sm" data-action="verify-key" ${state.busy ? 'disabled' : ''}>Check Key File</button>
              </label>
              <input id="f-keypath" class="mono" type="text" placeholder="C:\\Users\\You\\.ssh\\id_ed25519" value="${escapeHtml(f.privateKeyPath)}" data-field="privateKeyPath" />
              <div class="field-hint">Private key stays locally on your machine and is never exposed to AI models.</div>
            </div>

            <div class="field full">
              <label for="f-passphrase">
                <span>Key Passphrase ${keyLooksEncrypted ? '(Required for encrypted key)' : '(Optional — only if key is encrypted)'}</span>
              </label>
              <input id="f-passphrase" type="password" placeholder="${f.hasPassphrase ? 'Stored securely (AES-256-GCM) — leave blank to keep' : 'Leave blank if your key has no passphrase'}" value="${escapeHtml(f.passphrase)}" data-field="passphrase" autocomplete="off" />
              ${
                f.hasPassphrase
                  ? `<label class="checkbox-row" style="margin-top:4px;"><input type="checkbox" data-field="clearPassphrase" ${f.clearPassphrase ? 'checked' : ''} /> Clear stored passphrase</label>`
                  : ''
              }
            </div>
          `
              : `
            <div class="field full">
              <label for="f-password">SSH Password *</label>
              <input id="f-password" type="password" placeholder="${f.hasPassword ? 'Stored securely (AES-256-GCM) — leave blank to keep' : 'Enter SSH password'}" value="${escapeHtml(f.password)}" data-field="password" autocomplete="off" />
              <div class="field-hint">Encrypted locally with AES-256-GCM. Never exposed to AI models. SSH Key authentication is strongly recommended over passwords.</div>
            </div>
          `
          }
        </div>

        <details class="advanced">
          <summary>Advanced Connection Options (Default CWD, Host Key Policy, Timeout, Notes)</summary>
          <div class="form-grid">
            <div class="field">
              <label for="f-cwd">Default Working Directory</label>
              <input id="f-cwd" class="mono" type="text" placeholder="e.g. /opt/app or leave blank" value="${escapeHtml(f.defaultCwd)}" data-field="defaultCwd" />
            </div>
            <div class="field">
              <label for="f-policy">Host Key Verification</label>
              <select id="f-policy" data-field="hostKeyPolicy">
                <option value="accept-new" ${f.hostKeyPolicy === 'accept-new' ? 'selected' : ''}>Trust on First Use (accept-new, recommended)</option>
                <option value="strict" ${f.hostKeyPolicy === 'strict' ? 'selected' : ''}>Strict (must already be trusted)</option>
                <option value="off" ${f.hostKeyPolicy === 'off' ? 'selected' : ''}>Off (not recommended)</option>
              </select>
            </div>
            <div class="field">
              <label for="f-timeout">Connect Timeout (seconds)</label>
              <input id="f-timeout" type="number" min="3" max="60" value="${escapeHtml(f.connectTimeoutSec)}" data-field="connectTimeoutSec" />
            </div>
            <div class="field">
              <label for="f-notes">Server Notes for AI Models</label>
              <input id="f-notes" type="text" placeholder="e.g. Runs nginx + postgres; validate configs before reload" value="${escapeHtml(f.notes)}" data-field="notes" />
            </div>
          </div>
        </details>

        <div class="form-actions">
          <label class="checkbox-row">
            <input type="checkbox" data-field="setAsDefault" ${f.setAsDefault ? 'checked' : ''} />
            <span>Set as default server for chats</span>
          </label>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button type="button" class="btn btn-success" data-action="test-draft" ${state.busy ? 'disabled' : ''}>
              ${state.testingId ? '<span class="spinner"></span> Testing...' : '⚡ Test Connection'}
            </button>
            <button type="button" class="btn btn-primary" data-action="save-form" ${state.busy ? 'disabled' : ''}>
              ${isEditing ? 'Save Changes' : 'Save Server'}
            </button>
          </div>
        </div>
      </div>

      ${renderTestPanel(state.testResult)}
    </div>
  `;
}

function renderAuditView() {
  return `
    <div class="section">
      <div class="security-box">
        <h4>Active Server Security &amp; Hygiene Guardrails (Enforced in Every Chat)</h4>
        <ul>
          <li><strong>Zero Leftover / Junk Files:</strong> Models are instructed never to leave stray scripts or temp files; any needed scratch files must live in <code>/tmp/agy-ssh-*</code> and be deleted immediately after use.</li>
          <li><strong>Safe Configuration Protocol:</strong> Always inspect configs before editing, validate syntax (<code>sshd -t</code>, <code>nginx -t</code>, <code>visudo -c</code>) prior to reload, and never weaken SSH/firewall security or set <code>chmod 777</code>.</li>
          <li><strong>Hard Guardrails &amp; Secret Isolation:</strong> Catastrophic commands (<code>rm -rf /</code>, fork bombs, unconfirmed disk wipes/reboots/firewall flushes) are blocked at the MCP server layer; private keys &amp; passphrases never enter model context.</li>
        </ul>
      </div>

      <div class="card">
        <div class="row-between" style="margin-bottom:10px;">
          <strong>Recent SSH Operations Audit Log (${state.auditLog.length})</strong>
          <div style="display:flex;gap:6px;">
            <button class="btn btn-sm" data-action="refresh">↻ Refresh</button>
            ${state.auditLog.length > 0 ? `<button class="btn btn-sm btn-danger" data-action="clear-audit">Clear Log</button>` : ''}
          </div>
        </div>

        ${
          state.auditLog.length === 0
            ? `<div style="color:var(--text-2);font-size:12px;padding:12px 0;">No operations recorded yet.</div>`
            : `
          <div style="overflow-x:auto;">
            <table class="audit-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Server</th>
                  <th>Tool</th>
                  <th>Target / Command</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                ${state.auditLog
                  .map((e) => {
                    const t = new Date(e.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
                    return `
                      <tr>
                        <td class="mono" style="white-space:nowrap;color:var(--text-3);">${escapeHtml(t)}</td>
                        <td style="white-space:nowrap;">${escapeHtml(e.serverName || e.serverId)}</td>
                        <td class="mono" style="white-space:nowrap;">${escapeHtml(e.tool)}</td>
                        <td class="mono" style="word-break:break-all;">${escapeHtml(e.target || '')}${e.detail ? `<div style="color:var(--text-3);font-size:10.5px;">${escapeHtml(e.detail)}</div>` : ''}</td>
                        <td style="white-space:nowrap;">
                          <span class="badge ${e.ok ? 'badge-pass' : 'badge-fail'}">${e.ok ? 'OK' : `ERR${e.exitCode != null ? ` (${e.exitCode})` : ''}`}</span>
                        </td>
                      </tr>
                    `;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>
        `
        }
      </div>
    </div>
  `;
}

function render() {
  const root = document.getElementById('app');
  if (!root) return;

  root.innerHTML = `
    <div class="app-shell">
      <header class="header">
        <div class="brand">
          <div class="brand-icon">&gt;_</div>
          <div>
            <h1 class="brand-title">SSH Commander</h1>
            <p class="brand-sub">Secure SSH server connections &amp; live diagnostics for AI chats</p>
          </div>
        </div>

        <nav class="tabs">
          <button class="tab-btn ${state.view === 'servers' ? 'active' : ''}" data-action="go-servers">
            Servers <span class="count-pill">${state.servers.length}</span>
          </button>
          <button class="tab-btn ${state.view === 'add' ? 'active' : ''}" data-action="go-add">
            ${state.form.id ? 'Edit Server' : '+ Add Server'}
          </button>
          <button class="tab-btn ${state.view === 'audit' ? 'active' : ''}" data-action="go-audit">
            Security &amp; Audit <span class="count-pill">${state.auditLog.length}</span>
          </button>
        </nav>
      </header>

      ${
        state.toast
          ? `<div class="toast ${escapeHtml(state.toast.kind)}"><span>${escapeHtml(state.toast.text)}</span><button class="btn btn-sm" data-action="dismiss-toast">✕</button></div>`
          : ''
      }

      ${state.view === 'servers' ? renderServersView() : ''}
      ${state.view === 'add' ? renderAddEditView() : ''}
      ${state.view === 'audit' ? renderAuditView() : ''}
    </div>
  `;
}

// Delegated event handling (clean, zero listener leaks)
document.addEventListener('input', (e) => {
  const el = e.target;
  const field = el?.dataset?.field;
  if (!field) return;
  if (el.type === 'checkbox') {
    state.form[field] = el.checked;
  } else {
    state.form[field] = el.value;
  }
});

document.addEventListener('change', (e) => {
  const el = e.target;
  const field = el?.dataset?.field;
  if (!field) return;
  if (el.type === 'checkbox') {
    state.form[field] = el.checked;
  } else {
    state.form[field] = el.value;
  }
});

document.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const action = btn.dataset.action;

  if (action === 'go-servers') {
    state.view = 'servers';
    state.form = createEmptyForm();
    render();
  } else if (action === 'go-add') {
    startAddServer();
  } else if (action === 'go-audit') {
    state.view = 'audit';
    render();
    refreshState();
  } else if (action === 'dismiss-toast') {
    state.toast = null;
    render();
  } else if (action === 'set-auth') {
    state.form.authMethod = btn.dataset.val === 'password' ? 'password' : 'key';
    render();
  } else if (action === 'pick-key') {
    state.form.privateKeyPath = btn.dataset.path || '';
    state.customKeyCheck = null;
    render();
  } else if (action === 'import-host') {
    applySshConfigHost(Number(btn.dataset.idx));
  } else if (action === 'rescan-keys') {
    handleRescanKeys();
  } else if (action === 'verify-key') {
    handleVerifyCustomKey();
  } else if (action === 'test-draft') {
    handleTestDraft();
  } else if (action === 'save-form') {
    handleSaveForm();
  } else if (action === 'test-saved') {
    handleTestSaved(btn.dataset.id);
  } else if (action === 'edit') {
    startEditServer(btn.dataset.id);
  } else if (action === 'set-default') {
    handleSetDefault(btn.dataset.id);
  } else if (action === 'delete') {
    handleDeleteServer(btn.dataset.id, btn.dataset.name);
  } else if (action === 'reset-fp') {
    handleResetFingerprint(btn.dataset.host, Number(btn.dataset.port));
  } else if (action === 'refresh') {
    refreshState();
  } else if (action === 'clear-audit') {
    handleClearAudit();
  } else if (action === 'use-in-chat') {
    const srv = state.servers.find((s) => s.id === btn.dataset.id);
    if (srv) handleUseInChat(srv);
  }
});

// Register MCP App handlers BEFORE connect()
let gotToolResult = false;

app.ontoolinput = () => {
  // Show subtle loading state only on initial mount
  if (!gotToolResult) render();
};

app.ontoolresult = (result) => {
  gotToolResult = true;
  if (result?.structuredContent) {
    applyServerState(result.structuredContent);
  }
  render();
};

app.onhostcontextchanged = (ctx) => {
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

async function init() {
  render();
  await app.connect();
  state.hostCaps = app.getHostCapabilities() || {};
  const ctx = app.getHostContext();
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
  render();

  // If mounted directly without an initial tool result payload, fetch state directly
  setTimeout(() => {
    if (!gotToolResult) {
      refreshState();
    }
  }, 200);
}

init().catch((err) => {
  const root = document.getElementById('app');
  if (root) {
    root.innerHTML = `<div style="padding:20px;font-family:system-ui;">Failed to initialize SSH Commander UI: ${escapeHtml(err.message)}</div>`;
  }
});
