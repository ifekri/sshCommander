/**
 * Persistent storage for SSH Commander profiles, encrypted credentials,
 * known host fingerprints (TOFU), command audit logs, and temp file tracking.
 *
 * All sensitive credentials (optional key passphrases or passwords) are encrypted
 * at rest with AES-256-GCM using a per-installation random 32-byte key stored
 * inside the plugin data directory. Private keys stay on disk and are never copied.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

const MAX_AUDIT_ENTRIES = 300;

export class ProfileStore {
  /**
   * @param {string} dataDir
   */
  constructor(dataDir) {
    this.dataDir = dataDir || path.join(os.homedir(), '.gemini', 'config', 'plugin-data', 'ssh-commander');
    fs.mkdirSync(this.dataDir, { recursive: true });

    this.keyFile = path.join(this.dataDir, '.master.key');
    this.profilesFile = path.join(this.dataDir, 'profiles.json');
    this.auditFile = path.join(this.dataDir, 'audit.json');
    this.masterKey = this._loadOrCreateMasterKey();
  }

  _loadOrCreateMasterKey() {
    if (fs.existsSync(this.keyFile)) {
      const hex = fs.readFileSync(this.keyFile, 'utf8').trim();
      const buf = Buffer.from(hex, 'hex');
      if (buf.length === 32) return buf;
    }
    const key = crypto.randomBytes(32);
    fs.writeFileSync(this.keyFile, key.toString('hex'), { mode: 0o600 });
    return key;
  }

  /**
   * Encrypt a secret string using AES-256-GCM.
   * @param {string} plaintext
   * @returns {string | null}
   */
  encryptSecret(plaintext) {
    if (!plaintext) return null;
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.masterKey, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `v1:${iv.toString('base64')}:${tag.toString('base64')}:${encrypted.toString('base64')}`;
  }

  /**
   * Decrypt a secret string encrypted by encryptSecret().
   * @param {string | null | undefined} ciphertext
   * @returns {string | null}
   */
  decryptSecret(ciphertext) {
    if (!ciphertext || typeof ciphertext !== 'string') return null;
    if (!ciphertext.startsWith('v1:')) return null;
    try {
      const [, ivB64, tagB64, dataB64] = ciphertext.split(':');
      const iv = Buffer.from(ivB64, 'base64');
      const tag = Buffer.from(tagB64, 'base64');
      const data = Buffer.from(dataB64, 'base64');
      const decipher = crypto.createDecipheriv('aes-256-gcm', this.masterKey, iv);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
    } catch {
      return null;
    }
  }

  _readProfilesDoc() {
    if (!fs.existsSync(this.profilesFile)) {
      return { version: 1, defaultServerId: null, servers: [], knownHosts: {} };
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(this.profilesFile, 'utf8'));
      return {
        version: 1,
        defaultServerId: parsed.defaultServerId || null,
        servers: Array.isArray(parsed.servers) ? parsed.servers : [],
        knownHosts: parsed.knownHosts && typeof parsed.knownHosts === 'object' ? parsed.knownHosts : {},
      };
    } catch {
      return { version: 1, defaultServerId: null, servers: [], knownHosts: {} };
    }
  }

  _writeProfilesDoc(doc) {
    const tmp = `${this.profilesFile}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(doc, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.profilesFile);
  }

  /**
   * Return a sanitized view of a server profile (NEVER includes decrypted or encrypted secrets).
   * @param {object} srv
   * @param {string | null} defaultId
   */
  toPublicProfile(srv, defaultId) {
    return {
      id: srv.id,
      name: srv.name,
      host: srv.host,
      port: srv.port,
      username: srv.username,
      authMethod: srv.authMethod,
      privateKeyPath: srv.privateKeyPath || '',
      hasPassphrase: Boolean(srv.encryptedPassphrase),
      hasPassword: Boolean(srv.encryptedPassword),
      environment: srv.environment || 'production',
      defaultCwd: srv.defaultCwd || '',
      connectTimeoutSec: srv.connectTimeoutSec || 15,
      hostKeyPolicy: srv.hostKeyPolicy || 'accept-new',
      notes: srv.notes || '',
      isDefault: srv.id === defaultId,
      lastTest: srv.lastTest || null,
      createdAt: srv.createdAt,
      updatedAt: srv.updatedAt,
    };
  }

  /**
   * List all saved servers in sanitized public form.
   */
  listServers() {
    const doc = this._readProfilesDoc();
    return {
      defaultServerId: doc.defaultServerId,
      servers: doc.servers.map((s) => this.toPublicProfile(s, doc.defaultServerId)),
    };
  }

  /**
   * Resolve a server by ID, name (case-insensitive), or default when omitted.
   * Returns raw server record WITH decrypted secrets (for internal SSH engine use only!).
   * @param {string | undefined} identifier
   */
  resolveServerInternal(identifier) {
    const doc = this._readProfilesDoc();
    let srv = null;
    if (!identifier) {
      if (doc.defaultServerId) {
        srv = doc.servers.find((s) => s.id === doc.defaultServerId) || null;
      }
      if (!srv && doc.servers.length === 1) {
        srv = doc.servers[0];
      }
    } else {
      const needle = identifier.trim().toLowerCase();
      srv =
        doc.servers.find((s) => s.id === identifier) ||
        doc.servers.find((s) => s.name.toLowerCase() === needle) ||
        doc.servers.find((s) => `${s.username}@${s.host}`.toLowerCase() === needle) ||
        doc.servers.find((s) => s.host.toLowerCase() === needle) ||
        null;
    }
    if (!srv) return null;
    return {
      ...srv,
      passphrase: this.decryptSecret(srv.encryptedPassphrase),
      password: this.decryptSecret(srv.encryptedPassword),
      isDefault: srv.id === doc.defaultServerId,
    };
  }

  /**
   * Save or update a server profile.
   * @param {object} input
   */
  saveServer(input) {
    const doc = this._readProfilesDoc();
    const now = new Date().toISOString();

    const host = String(input.host || '').trim();
    const username = String(input.username || '').trim();
    const port = Number.parseInt(String(input.port ?? 22), 10);
    if (!host) throw new Error('Server host / IP address is required.');
    if (!username) throw new Error('SSH username is required.');
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Port must be an integer between 1 and 65535.');
    }

    const authMethod = input.authMethod === 'password' ? 'password' : 'key';
    const privateKeyPath = authMethod === 'key' ? String(input.privateKeyPath || '').trim() : '';
    if (authMethod === 'key' && !privateKeyPath) {
      throw new Error('An SSH private key must be selected when using key authentication.');
    }

    const name = String(input.name || `${username}@${host}`).trim();
    const environment = ['production', 'staging', 'development', 'lab'].includes(input.environment)
      ? input.environment
      : 'production';
    const hostKeyPolicy = ['accept-new', 'strict', 'off'].includes(input.hostKeyPolicy)
      ? input.hostKeyPolicy
      : 'accept-new';

    const existingIdx = input.id ? doc.servers.findIndex((s) => s.id === input.id) : -1;
    const existing = existingIdx >= 0 ? doc.servers[existingIdx] : null;

    // Duplicate name check
    const nameCollision = doc.servers.find(
      (s) => s.name.toLowerCase() === name.toLowerCase() && s.id !== existing?.id,
    );
    if (nameCollision) {
      throw new Error(`A server profile named "${name}" already exists. Choose a unique name.`);
    }

    // Secret handling: preserve existing encrypted secret unless explicitly replaced or cleared
    let encryptedPassphrase = existing?.encryptedPassphrase || null;
    if (input.clearPassphrase) {
      encryptedPassphrase = null;
    } else if (typeof input.passphrase === 'string' && input.passphrase.length > 0) {
      encryptedPassphrase = this.encryptSecret(input.passphrase);
    }

    let encryptedPassword = existing?.encryptedPassword || null;
    if (input.clearPassword) {
      encryptedPassword = null;
    } else if (typeof input.password === 'string' && input.password.length > 0) {
      encryptedPassword = this.encryptSecret(input.password);
    }

    if (authMethod === 'password' && !encryptedPassword) {
      throw new Error('A password is required when using password authentication.');
    }

    const id = existing?.id || `srv_${crypto.randomBytes(6).toString('hex')}`;
    const record = {
      id,
      name,
      host,
      port,
      username,
      authMethod,
      privateKeyPath,
      encryptedPassphrase,
      encryptedPassword,
      environment,
      defaultCwd: String(input.defaultCwd || '').trim(),
      connectTimeoutSec: Math.min(60, Math.max(3, Number.parseInt(String(input.connectTimeoutSec ?? 15), 10) || 15)),
      hostKeyPolicy,
      notes: String(input.notes || '').trim(),
      lastTest: input.lastTest !== undefined ? input.lastTest : existing?.lastTest || null,
      createdAt: existing?.createdAt || now,
      updatedAt: now,
    };

    if (existingIdx >= 0) {
      doc.servers[existingIdx] = record;
    } else {
      doc.servers.push(record);
    }

    if (input.setAsDefault || !doc.defaultServerId || doc.servers.length === 1) {
      doc.defaultServerId = id;
    }

    this._writeProfilesDoc(doc);
    return this.toPublicProfile(record, doc.defaultServerId);
  }

  /**
   * Update the cached lastTest diagnostic summary on a saved server.
   * @param {string} id
   * @param {object} testSummary
   */
  recordTestResult(id, testSummary) {
    const doc = this._readProfilesDoc();
    const srv = doc.servers.find((s) => s.id === id);
    if (!srv) return;
    srv.lastTest = testSummary;
    srv.updatedAt = new Date().toISOString();
    this._writeProfilesDoc(doc);
  }

  /**
   * Set the default server ID.
   * @param {string} id
   */
  setDefaultServer(id) {
    const doc = this._readProfilesDoc();
    if (!doc.servers.some((s) => s.id === id)) {
      throw new Error(`Server "${id}" not found.`);
    }
    doc.defaultServerId = id;
    this._writeProfilesDoc(doc);
    return this.listServers();
  }

  /**
   * Delete a server profile by ID.
   * @param {string} id
   */
  deleteServer(id) {
    const doc = this._readProfilesDoc();
    const idx = doc.servers.findIndex((s) => s.id === id);
    if (idx < 0) throw new Error(`Server "${id}" not found.`);
    const [removed] = doc.servers.splice(idx, 1);
    if (doc.defaultServerId === id) {
      doc.defaultServerId = doc.servers[0]?.id || null;
    }
    this._writeProfilesDoc(doc);
    return { deleted: removed.name, ...this.listServers() };
  }

  /**
   * Known hosts TOFU verification & storage.
   * @param {string} host
   * @param {number} port
   */
  getKnownHost(host, port) {
    const doc = this._readProfilesDoc();
    return doc.knownHosts[`${host}:${port}`] || null;
  }

  setKnownHost(host, port, fingerprint, algo = 'ssh') {
    const doc = this._readProfilesDoc();
    doc.knownHosts[`${host}:${port}`] = {
      fingerprint,
      algo,
      trustedAt: new Date().toISOString(),
    };
    this._writeProfilesDoc(doc);
  }

  clearKnownHost(host, port) {
    const doc = this._readProfilesDoc();
    delete doc.knownHosts[`${host}:${port}`];
    this._writeProfilesDoc(doc);
  }

  /**
   * Append an audit entry for operations performed by AI models or tests.
   * @param {object} entry
   */
  appendAudit(entry) {
    let entries = [];
    if (fs.existsSync(this.auditFile)) {
      try {
        entries = JSON.parse(fs.readFileSync(this.auditFile, 'utf8'));
        if (!Array.isArray(entries)) entries = [];
      } catch {
        entries = [];
      }
    }
    entries.unshift({
      id: `aud_${crypto.randomBytes(4).toString('hex')}`,
      timestamp: new Date().toISOString(),
      ...entry,
    });
    if (entries.length > MAX_AUDIT_ENTRIES) {
      entries = entries.slice(0, MAX_AUDIT_ENTRIES);
    }
    const tmp = `${this.auditFile}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(entries, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.auditFile);
  }

  /**
   * Read recent audit entries.
   * @param {number} limit
   * @param {string | undefined} serverId
   */
  getAuditLog(limit = 50, serverId = undefined) {
    if (!fs.existsSync(this.auditFile)) return [];
    try {
      const entries = JSON.parse(fs.readFileSync(this.auditFile, 'utf8'));
      if (!Array.isArray(entries)) return [];
      const filtered = serverId ? entries.filter((e) => e.serverId === serverId) : entries;
      return filtered.slice(0, Math.min(limit, MAX_AUDIT_ENTRIES));
    } catch {
      return [];
    }
  }

  clearAuditLog() {
    fs.writeFileSync(this.auditFile, '[]', { mode: 0o600 });
  }
}
