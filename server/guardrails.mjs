/**
 * Safety guardrails, catastrophic command detection, secret redaction,
 * and output hygiene utilities for SSH Commander.
 */

const CATASTROPHIC_PATTERNS = [
  {
    id: 'rm-root',
    pattern: /(^|[;&|]\s*)(sudo\s+)?rm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive)\s+(\/\s*$|\/\*|\/(\s|[;&|])|--no-preserve-root)/i,
    reason: 'Recursive force deletion targeting root filesystem (/) is blocked for safety.',
  },
  {
    id: 'fork-bomb',
    pattern: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
    reason: 'Fork bomb pattern detected and blocked.',
  },
  {
    id: 'mkfs-disk',
    pattern: /(^|[;&|]\s*)(sudo\s+)?mkfs(\.[a-z0-9]+)?\s+/i,
    reason: 'Filesystem formatting (mkfs) requires explicit confirm_dangerous=true.',
  },
  {
    id: 'dd-raw-disk',
    pattern: /(^|[;&|]\s*)(sudo\s+)?dd\s+.*of=\/dev\/(sd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)/i,
    reason: 'Direct raw disk overwrite via dd requires explicit confirm_dangerous=true.',
  },
  {
    id: 'wipefs-disk',
    pattern: /(^|[;&|]\s*)(sudo\s+)?wipefs\s+/i,
    reason: 'Wiping disk signatures (wipefs) requires explicit confirm_dangerous=true.',
  },
  {
    id: 'chmod-777-root',
    pattern: /(^|[;&|]\s*)(sudo\s+)?chmod\s+(-[a-zA-Z]*R[a-zA-Z]*\s+)?(0?777|a\+rwx)\s+\/(etc|usr|var|bin|lib|root)?(\s|$|[;&|])/i,
    reason: 'Setting world-writable 777 permissions on critical system directories is blocked for security.',
  },
  {
    id: 'chown-root-system',
    pattern: /(^|[;&|]\s*)(sudo\s+)?chown\s+-[a-zA-Z]*R[a-zA-Z]*\s+[^\s]+\s+\/(etc|usr|var|bin|lib)?(\s|$|[;&|])/i,
    reason: 'Recursive ownership change on critical system directories requires explicit confirm_dangerous=true.',
  },
  {
    id: 'shutdown-reboot',
    pattern: /(^|[;&|]\s*)(sudo\s+)?(shutdown|poweroff|halt|reboot|init\s+[06])(\s|$|[;&|])/i,
    reason: 'System shutdown/reboot requires explicit confirm_dangerous=true.',
  },
  {
    id: 'firewall-flush',
    pattern: /(^|[;&|]\s*)(sudo\s+)?(iptables\s+-F|iptables\s+--flush|ufw\s+disable|ufw\s+--force\s+reset|nft\s+flush\s+ruleset)(\s|$|[;&|])/i,
    reason: 'Disabling or flushing firewall rules can expose the server or sever SSH; requires explicit confirm_dangerous=true.',
  },
];

const SENSITIVE_CONFIG_PATHS = [
  /^\/etc\/ssh\//,
  /^\/etc\/sudoers/,
  /^\/etc\/passwd$/,
  /^\/etc\/shadow$/,
  /^\/etc\/nginx\//,
  /^\/etc\/apache2\//,
  /^\/etc\/httpd\//,
  /^\/etc\/caddy\//,
  /^\/etc\/systemd\/system\//,
  /^\/etc\/ufw\//,
  /^\/etc\/iptables\//,
  /^\/etc\/fstab$/,
  /^\/etc\/hosts$/,
  /^\/etc\/crontab$/,
  /^\/etc\/cron\./,
];

/**
 * Evaluate a command string for catastrophic or high-risk patterns.
 * @param {string} command
 * @param {boolean} confirmDangerous
 * @returns {{ allowed: boolean, blockedId?: string, reason?: string, warnings: string[] }}
 */
export function evaluateCommandSafety(command, confirmDangerous = false) {
  const warnings = [];
  const trimmed = (command || '').trim();
  if (!trimmed) {
    return { allowed: false, blockedId: 'empty', reason: 'Command must not be empty.', warnings };
  }

  for (const rule of CATASTROPHIC_PATTERNS) {
    if (rule.pattern.test(trimmed)) {
      if (rule.id === 'fork-bomb' || rule.id === 'rm-root') {
        return {
          allowed: false,
          blockedId: rule.id,
          reason: `${rule.reason} This command is hard-blocked to protect the server.`,
          warnings,
        };
      }
      if (!confirmDangerous) {
        return {
          allowed: false,
          blockedId: rule.id,
          reason: `${rule.reason} Verify with the user and pass confirm_dangerous: true if intentional.`,
          warnings,
        };
      }
      warnings.push(`High-risk operation acknowledged (${rule.id}).`);
    }
  }

  if (/\bchmod\s+.*777\b/.test(trimmed)) {
    warnings.push('Security notice: chmod 777 grants world-writable access; prefer least-privilege permissions (e.g., 640/750/600).');
  }

  if (/curl\s+[^|]+\|\s*(sudo\s+)?(ba)?sh\b|wget\s+[^|]+\|\s*(sudo\s+)?(ba)?sh\b/i.test(trimmed)) {
    warnings.push('Security notice: Piping remote scripts directly into a shell is risky; inspect the script before executing.');
  }

  if (/\/etc\/ssh\/sshd_config/.test(trimmed)) {
    warnings.push('SSH config notice: Always validate with `sshd -t` before reloading sshd so you do not lock out SSH access.');
  }

  return { allowed: true, warnings };
}

/**
 * Check if a remote file path is a sensitive system config path.
 * @param {string} remotePath
 * @returns {boolean}
 */
export function isSensitiveConfigPath(remotePath) {
  if (!remotePath) return false;
  const normalized = remotePath.replace(/\\/g, '/');
  return SENSITIVE_CONFIG_PATHS.some((re) => re.test(normalized));
}

/**
 * Validate a remote path (basic sanity: non-empty, no null bytes).
 * @param {string} remotePath
 * @returns {string}
 */
export function sanitizeRemotePath(remotePath) {
  if (typeof remotePath !== 'string' || !remotePath.trim()) {
    throw new Error('Remote path must be a non-empty string.');
  }
  if (remotePath.includes('\0')) {
    throw new Error('Remote path contains invalid null byte.');
  }
  return remotePath.trim();
}

/**
 * Truncate large command output while preserving head and tail context.
 * @param {string} text
 * @param {number} maxBytes
 * @returns {{ text: string, truncated: boolean, originalBytes: number }}
 */
export function truncateOutput(text, maxBytes = 65536) {
  const str = typeof text === 'string' ? text : '';
  const originalBytes = Buffer.byteLength(str, 'utf8');
  if (originalBytes <= maxBytes) {
    return { text: str, truncated: false, originalBytes };
  }
  const headSize = Math.floor(maxBytes * 0.65);
  const tailSize = Math.floor(maxBytes * 0.3);
  const buf = Buffer.from(str, 'utf8');
  const head = buf.subarray(0, headSize).toString('utf8');
  const tail = buf.subarray(buf.length - tailSize).toString('utf8');
  const omitted = originalBytes - headSize - tailSize;
  return {
    text: `${head}\n\n... [truncated ${omitted.toLocaleString()} bytes of ${originalBytes.toLocaleString()} total bytes] ...\n\n${tail}`,
    truncated: true,
    originalBytes,
  };
}

/**
 * Safely redact secrets from any string before logging or returning errors.
 * @param {string} input
 * @param {string[]} secrets
 * @returns {string}
 */
export function redactSecrets(input, secrets = []) {
  let out = String(input ?? '');
  for (const secret of secrets) {
    if (secret && secret.length >= 3) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  // Redact any accidentally echoed private key blocks
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    '[REDACTED PRIVATE KEY]',
  );
  return out;
}

/**
 * Shell-escape a string safely for POSIX sh single-quote usage.
 * @param {string} value
 * @returns {string}
 */
export function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}
