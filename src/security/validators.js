import net from 'node:net';

const CONTAINER_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
const PG_IDENT_RE = /^[a-zA-Z_][a-zA-Z0-9_$-]{0,62}$/;
const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,40}$/;

// Local checks from the user's PC/network must never be treated as attacks.
const PROTECTED_IPS = new Set(['127.0.0.1', '::1', '0.0.0.0', '::', '192.168.66.235']);

export function validateUsername(username) {
  return typeof username === 'string' && USERNAME_RE.test(username);
}

export function validatePasswordStrength(password) {
  if (typeof password !== 'string' || password.length < 10 || password.length > 128) {
    return { ok: false, reason: 'Password harus 10 hingga 128 karakter' };
  }
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  if (!hasUpper || !hasLower || !hasDigit) {
    return { ok: false, reason: 'Password wajib mengandung huruf besar, huruf kecil, dan angka' };
  }
  return { ok: true };
}

export function isValidIp(ip) {
  return typeof ip === 'string' && net.isIP(ip.trim()) !== 0;
}

export function isValidIpOrCidr(input) {
  if (typeof input !== 'string') return false;
  const trimmed = input.trim();
  if (net.isIP(trimmed) !== 0) return true;
  const parts = trimmed.split('/');
  if (parts.length !== 2) return false;
  const [ip, prefixStr] = parts;
  const ver = net.isIP(ip);
  if (ver === 0) return false;
  if (!/^\d{1,3}$/.test(prefixStr)) return false;
  const prefix = Number(prefixStr);
  return ver === 4 ? prefix >= 8 && prefix <= 32 : prefix >= 32 && prefix <= 128;
}

function ipNumber(ip) {
  if (net.isIP(ip) === 4) {
    return { bits: 32, value: ip.split('.').reduce((n, part) => (n << 8n) | BigInt(part), 0n) };
  }
  if (net.isIP(ip) !== 6) return null;
  let input = ip.toLowerCase().split('%')[0];
  if (input.includes('.')) {
    const lastColon = input.lastIndexOf(':');
    const octets = input.slice(lastColon + 1).split('.').map(Number);
    input = `${input.slice(0, lastColon)}:${((octets[0] << 8) | octets[1]).toString(16)}:${((octets[2] << 8) | octets[3]).toString(16)}`;
  }
  const halves = input.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  const groups = [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  if (groups.length !== 8) return null;
  return { bits: 128, value: groups.reduce((n, part) => (n << 16n) | BigInt(`0x${part || '0'}`), 0n) };
}

function matchesNetwork(address, network) {
  const [base, prefixText] = String(network).split('/');
  const candidate = ipNumber(address);
  const start = ipNumber(base);
  if (!candidate || !start || candidate.bits !== start.bits) return false;
  const prefix = prefixText === undefined ? start.bits : Number(prefixText);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > start.bits) return false;
  const hostBits = BigInt(start.bits - prefix);
  const mask = ((1n << BigInt(start.bits)) - 1n) ^ ((1n << hostBits) - 1n);
  return (candidate.value & mask) === (start.value & mask);
}

export function isProtectedIp(ip, trustedIps = []) {
  let clean = String(ip || '').trim().split('/')[0];
  if (clean.startsWith('::ffff:')) clean = clean.slice('::ffff:'.length);
  return PROTECTED_IPS.has(clean) || clean.startsWith('127.') ||
    (Array.isArray(trustedIps) && trustedIps.some((network) => matchesNetwork(clean, network)));
}

export function validateContainerName(name) {
  return typeof name === 'string' && CONTAINER_NAME_RE.test(name);
}

export function validatePgIdentifier(ident) {
  return typeof ident === 'string' && PG_IDENT_RE.test(ident);
}

export function quotePgIdentifier(ident) {
  if (!validatePgIdentifier(ident)) {
    throw new Error(`Identifier PostgreSQL tidak valid: ${String(ident)}`);
  }
  return `"${ident.replace(/"/g, '""')}"`;
}

export function validateHost(host) {
  if (typeof host !== 'string') return false;
  const clean = host.trim();
  return net.isIP(clean) !== 0 || HOSTNAME_RE.test(clean);
}

export function validatePort(port) {
  const n = Number(port);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

export function validateSafeHttpUrl(rawUrl, { allowPrivate = true } = {}) {
  if (typeof rawUrl !== 'string' || rawUrl.length > 2048) {
    return { ok: false, reason: 'URL terlalu panjang atau tidak valid' };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: 'Format URL tidak valid' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: 'Hanya protokol http:// dan https:// yang diizinkan' };
  }
  const host = parsed.hostname.toLowerCase();
  // Block cloud metadata SSRF targets unconditionally
  if (host === '169.254.169.254' || host === 'metadata.google.internal' || host === '100.100.100.200') {
    return { ok: false, reason: 'Host metadata cloud diblokir demi keamanan SSRF' };
  }
  if (!allowPrivate && (host === 'localhost' || host.startsWith('127.') || host.startsWith('10.') || host.startsWith('192.168.'))) {
    return { ok: false, reason: 'Host jaringan internal tidak diizinkan' };
  }
  return { ok: true, url: parsed.toString(), domain: parsed.hostname, port: parsed.port || (parsed.protocol === 'https:' ? '443' : '80') };
}

export function sanitizeLogText(text, maxLength = 4000) {
  const cleaned = String(text ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '');
  if (cleaned.length <= maxLength) return cleaned;
  return cleaned.slice(0, maxLength) + '\n... [terpotong]';
}

const SENSITIVE_KEY_RE = /(pass|pwd|secret|token|key|auth|credential|dsn|private|api_key|webhook)/i;

export function maskEnvEntries(envList) {
  if (!Array.isArray(envList)) return [];
  return envList.map((entry) => {
    const str = String(entry);
    const eq = str.indexOf('=');
    if (eq === -1) return str;
    const k = str.slice(0, eq);
    const v = str.slice(eq + 1);
    if (SENSITIVE_KEY_RE.test(k) || /^postgres(ql)?:\/\/|^redis:\/\//i.test(v)) {
      return `${k}=•••••••• (disembunyikan)`;
    }
    return str;
  });
}

const FORBIDDEN_SQL_RE = /\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|CALL|DO|EXECUTE|PREPARE|DEALLOCATE|VACUUM|REINDEX|CLUSTER|LOCK|COMMENT|SECURITY|SET\s+ROLE|RESET\s+ROLE|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export|lo_get|lo_put|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|dblink)\b/i;

export function validateReadOnlySql(rawSql) {
  if (typeof rawSql !== 'string' || !rawSql.trim()) {
    return { ok: false, reason: 'Query SQL tidak boleh kosong' };
  }
  if (rawSql.length > 4000) {
    return { ok: false, reason: 'Query SQL maksimal 4000 karakter' };
  }
  // Strip SQL comments and single-quoted string literals before keyword analysis
  const stripped = rawSql
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\r\n]*/g, ' ')
    .replace(/'(?:''|[^'])*'/g, "''")
    .trim()
    .replace(/;+\s*$/, '');

  if (stripped.includes(';')) {
    return { ok: false, reason: 'Hanya 1 statement SQL yang diizinkan (multi-statement diblokir)' };
  }
  if (!/^(SELECT|WITH|EXPLAIN|SHOW)\b/i.test(stripped)) {
    return { ok: false, reason: 'SQL Inspector hanya mengizinkan query read-only (SELECT, WITH, EXPLAIN, SHOW)' };
  }
  const forbiddenMatch = stripped.match(FORBIDDEN_SQL_RE);
  if (forbiddenMatch) {
    return { ok: false, reason: `Keyword/fungsi berisiko tidak diizinkan di Read-Only SQL Inspector: ${forbiddenMatch[1]}` };
  }
  return { ok: true, sql: rawSql.trim().replace(/;+\s*$/, '') };
}

export function parseSafeJson(raw, fallback = null) {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}
