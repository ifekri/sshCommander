/**
 * Discovers existing SSH private keys on the local machine (~/.ssh),
 * validates user-supplied key paths, and parses ~/.ssh/config for 1-click import.
 *
 * Security invariant: Private key file contents are NEVER returned to callers
 * or serialized to the LLM. Only metadata (path, type, fingerprint, encrypted flag) is returned.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

const IGNORED_FILENAMES = new Set([
  'known_hosts',
  'known_hosts.old',
  'authorized_keys',
  'authorized_keys2',
  'config',
  'environment',
  'rc',
  '.ds_store',
  'thumbs.db',
  'desktop.ini',
]);

/**
 * Expand leading ~ to the current user's home directory.
 * @param {string} inputPath
 * @returns {string}
 */
export function expandHome(inputPath) {
  if (!inputPath || typeof inputPath !== 'string') return '';
  const trimmed = inputPath.trim();
  if (trimmed === '~') return os.homedir();
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return path.join(os.homedir(), trimmed.slice(2));
  }
  return trimmed;
}

/**
 * Inspect an OpenSSH binary key blob to determine cipher (encrypted?) and key algorithm.
 * @param {string} content
 * @returns {{ encrypted: boolean, keyType: string }}
 */
function inspectOpenSshKeyHeader(content) {
  const result = { encrypted: false, keyType: 'openssh' };
  try {
    const match = content.match(
      /-----BEGIN OPENSSH PRIVATE KEY-----\s*([\s\S]+?)\s*-----END OPENSSH PRIVATE KEY-----/,
    );
    if (!match) return result;
    const raw = Buffer.from(match[1].replace(/\s+/g, ''), 'base64');
    const magic = 'openssh-key-v1\0';
    if (raw.subarray(0, magic.length).toString('ascii') !== magic) return result;

    let offset = magic.length;
    const readString = () => {
      if (offset + 4 > raw.length) return null;
      const len = raw.readUInt32BE(offset);
      offset += 4;
      if (offset + len > raw.length) return null;
      const val = raw.subarray(offset, offset + len);
      offset += len;
      return val;
    };

    const cipherBuf = readString();
    const kdfBuf = readString();
    readString(); // kdfoptions
    if (cipherBuf) {
      const cipher = cipherBuf.toString('ascii');
      result.encrypted = cipher !== 'none';
    }
    if (kdfBuf && kdfBuf.toString('ascii') !== 'none') {
      result.encrypted = true;
    }

    // Number of keys (uint32)
    if (offset + 4 <= raw.length) {
      const numKeys = raw.readUInt32BE(offset);
      offset += 4;
      if (numKeys >= 1) {
        const pubBlob = readString();
        if (pubBlob && pubBlob.length >= 4) {
          const algoLen = pubBlob.readUInt32BE(0);
          if (4 + algoLen <= pubBlob.length) {
            const algo = pubBlob.subarray(4, 4 + algoLen).toString('ascii');
            if (algo.includes('ed25519')) result.keyType = 'ED25519';
            else if (algo.includes('rsa')) result.keyType = 'RSA';
            else if (algo.includes('ecdsa')) result.keyType = 'ECDSA';
            else if (algo.includes('dss') || algo.includes('dsa')) result.keyType = 'DSA';
            else result.keyType = algo.toUpperCase();
          }
        }
      }
    }
  } catch {
    // fallback safely
  }
  return result;
}

/**
 * Compute SHA256 fingerprint from a companion .pub file if present.
 * @param {string} privKeyPath
 * @returns {{ fingerprint: string | null, comment: string | null, pubType: string | null }}
 */
function readCompanionPublicKey(privKeyPath) {
  const pubPath = `${privKeyPath}.pub`;
  try {
    if (!fs.existsSync(pubPath)) return { fingerprint: null, comment: null, pubType: null };
    const line = fs.readFileSync(pubPath, 'utf8').trim().split(/\r?\n/)[0] || '';
    const parts = line.trim().split(/\s+/);
    if (parts.length < 2) return { fingerprint: null, comment: null, pubType: null };
    const keyBytes = Buffer.from(parts[1], 'base64');
    const hash = crypto.createHash('sha256').update(keyBytes).digest('base64').replace(/=+$/, '');
    let pubType = null;
    if (parts[0].includes('ed25519')) pubType = 'ED25519';
    else if (parts[0].includes('rsa')) pubType = 'RSA';
    else if (parts[0].includes('ecdsa')) pubType = 'ECDSA';
    return {
      fingerprint: `SHA256:${hash}`,
      comment: parts.slice(2).join(' ') || null,
      pubType,
    };
  } catch {
    return { fingerprint: null, comment: null, pubType: null };
  }
}

/**
 * Inspect a single candidate file path to see if it's a valid SSH private key.
 * @param {string} filePath
 * @returns {{
 *   valid: boolean,
 *   exists: boolean,
 *   path: string,
 *   name: string,
 *   keyType?: string,
 *   format?: string,
 *   encrypted?: boolean,
 *   fingerprint?: string | null,
 *   comment?: string | null,
 *   sizeBytes?: number,
 *   modifiedAt?: string,
 *   error?: string
 * }}
 */
export function inspectPrivateKeyFile(filePath) {
  const resolved = path.resolve(expandHome(filePath));
  const name = path.basename(resolved);

  if (!fs.existsSync(resolved)) {
    return { valid: false, exists: false, path: resolved, name, error: 'Key file not found.' };
  }

  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch (err) {
    return { valid: false, exists: true, path: resolved, name, error: `Cannot stat file: ${err.message}` };
  }

  if (!stat.isFile()) {
    return { valid: false, exists: true, path: resolved, name, error: 'Path is not a regular file.' };
  }

  if (stat.size === 0 || stat.size > 131072) {
    return {
      valid: false,
      exists: true,
      path: resolved,
      name,
      error: stat.size === 0 ? 'File is empty.' : 'File is too large to be an SSH private key.',
    };
  }

  let content;
  try {
    content = fs.readFileSync(resolved, 'utf8');
  } catch (err) {
    return { valid: false, exists: true, path: resolved, name, error: `Cannot read file: ${err.message}` };
  }

  let format = null;
  let keyType = 'UNKNOWN';
  let encrypted = false;

  if (/-----BEGIN OPENSSH PRIVATE KEY-----/.test(content)) {
    format = 'OpenSSH';
    const info = inspectOpenSshKeyHeader(content);
    keyType = info.keyType;
    encrypted = info.encrypted;
  } else if (/-----BEGIN RSA PRIVATE KEY-----/.test(content)) {
    format = 'PEM';
    keyType = 'RSA';
    encrypted = /Proc-Type:\s*4,ENCRYPTED/i.test(content);
  } else if (/-----BEGIN EC PRIVATE KEY-----/.test(content)) {
    format = 'PEM';
    keyType = 'ECDSA';
    encrypted = /Proc-Type:\s*4,ENCRYPTED/i.test(content);
  } else if (/-----BEGIN DSA PRIVATE KEY-----/.test(content)) {
    format = 'PEM';
    keyType = 'DSA';
    encrypted = /Proc-Type:\s*4,ENCRYPTED/i.test(content);
  } else if (/-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(content)) {
    format = 'PKCS#8';
    keyType = 'PKCS8';
    encrypted = true;
  } else if (/-----BEGIN PRIVATE KEY-----/.test(content)) {
    format = 'PKCS#8';
    keyType = 'PKCS8';
    encrypted = false;
  } else if (/^PuTTY-User-Key-File-\d+:/m.test(content)) {
    format = 'PuTTY PPK';
    const typeMatch = content.match(/^PuTTY-User-Key-File-\d+:\s*(\S+)/m);
    if (typeMatch) {
      if (typeMatch[1].includes('ed25519')) keyType = 'ED25519';
      else if (typeMatch[1].includes('rsa')) keyType = 'RSA';
      else if (typeMatch[1].includes('ecdsa')) keyType = 'ECDSA';
      else keyType = typeMatch[1].toUpperCase();
    }
    const encMatch = content.match(/^Encryption:\s*(\S+)/m);
    encrypted = Boolean(encMatch && encMatch[1].toLowerCase() !== 'none');
  } else {
    return {
      valid: false,
      exists: true,
      path: resolved,
      name,
      error: 'Unrecognized private key format (expected OpenSSH, PEM, PKCS#8, or PuTTY PPK).',
    };
  }

  const pub = readCompanionPublicKey(resolved);
  if ((keyType === 'UNKNOWN' || keyType === 'PKCS8' || keyType === 'openssh') && pub.pubType) {
    keyType = pub.pubType;
  }

  return {
    valid: true,
    exists: true,
    path: resolved,
    name,
    keyType,
    format,
    encrypted,
    fingerprint: pub.fingerprint,
    comment: pub.comment,
    sizeBytes: stat.size,
    modifiedAt: stat.mtime.toISOString(),
  };
}

/**
 * Scan standard SSH key directories on the local machine (~/.ssh and optional extra dirs).
 * @param {string[]} extraDirs
 * @returns {{ sshDir: string, keys: Array<object> }}
 */
export function discoverLocalSshKeys(extraDirs = []) {
  const sshDir = path.join(os.homedir(), '.ssh');
  const dirsToScan = [sshDir, ...extraDirs.map(expandHome)].filter(Boolean);
  const seen = new Set();
  const keys = [];

  for (const dir of dirsToScan) {
    if (!fs.existsSync(dir)) continue;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (!entry.isFile()) continue;
      const lower = entry.name.toLowerCase();
      if (IGNORED_FILENAMES.has(lower)) continue;
      if (lower.endsWith('.pub') || lower.endsWith('.bak') || lower.endsWith('.old') || lower.endsWith('.log')) {
        continue;
      }

      const fullPath = path.join(dir, entry.name);
      const normKey = fullPath.toLowerCase();
      if (seen.has(normKey)) continue;
      seen.add(normKey);

      const inspected = inspectPrivateKeyFile(fullPath);
      if (inspected.valid) {
        keys.push(inspected);
      }
    }
  }

  // Sort standard default key names first (id_ed25519, id_rsa, id_ecdsa)
  const priority = (name) => {
    const n = name.toLowerCase();
    if (n === 'id_ed25519') return 0;
    if (n === 'id_rsa') return 1;
    if (n === 'id_ecdsa') return 2;
    if (n.startsWith('id_')) return 3;
    return 4;
  };
  keys.sort((a, b) => priority(a.name) - priority(b.name) || a.name.localeCompare(b.name));

  return { sshDir, keys };
}

/**
 * Parse ~/.ssh/config into importable server profile candidates.
 * @returns {{ configPath: string, exists: boolean, hosts: Array<object> }}
 */
export function scanSshConfig() {
  const configPath = path.join(os.homedir(), '.ssh', 'config');
  if (!fs.existsSync(configPath)) {
    return { configPath, exists: false, hosts: [] };
  }

  let raw;
  try {
    raw = fs.readFileSync(configPath, 'utf8');
  } catch {
    return { configPath, exists: true, hosts: [] };
  }

  const hosts = [];
  let current = null;

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;

    const match = line.match(/^(\S+)(?:\s*=\s*|\s+)(.+)$/);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const val = match[2].trim().replace(/^["']|["']$/g, '');

    if (key === 'host') {
      if (current) hosts.push(current);
      // Skip wildcard-only blocks like Host *
      if (val.includes('*') || val.includes('?')) {
        current = null;
      } else {
        const alias = val.split(/\s+/)[0];
        current = {
          alias,
          host: alias,
          port: 22,
          username: '',
          privateKeyPath: '',
          proxyJump: '',
        };
      }
      continue;
    }

    if (!current) continue;
    if (key === 'hostname') current.host = val;
    else if (key === 'port') {
      const p = Number.parseInt(val, 10);
      if (p >= 1 && p <= 65535) current.port = p;
    } else if (key === 'user') current.username = val;
    else if (key === 'identityfile' && !current.privateKeyPath) {
      current.privateKeyPath = path.resolve(expandHome(val));
    } else if (key === 'proxyjump') current.proxyJump = val;
  }

  if (current) hosts.push(current);
  return { configPath, exists: true, hosts };
}
