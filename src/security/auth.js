import {
  hashPassword,
  verifyPassword,
  sha256Hex,
  hmacSha256Hex,
  randomToken,
  verifyTotp,
  safeTimingEqualHex,
} from './crypto.js';
import { appendAuditLog } from '../db/auditLog.js';

const RATE_WINDOW_MS = 5 * 60 * 1000;
const MAX_IP_ATTEMPTS = 20;

export class AuthService {
  constructor(db, config) {
    this.db = db;
    this.config = config;
    this.ipAttempts = new Map();
  }

  async initialize() {
    await this.bootstrapAdminFromEnv();
  }

  async bootstrapAdminFromEnv() {
    const count = Number((await this.db.prepare('SELECT COUNT(*) AS c FROM users').get()).c || 0);
    if (count > 0) return;
    if (this.config.adminBootstrapUsername && this.config.adminBootstrapPassword) {
      const hash = hashPassword(this.config.adminBootstrapPassword);
      await this.db.prepare(`
        INSERT INTO users (username, display_name, password_hash, role, created_at)
        VALUES (?, ?, ?, 'admin', ?)
      `).run(this.config.adminBootstrapUsername, 'Administrator', hash, new Date().toISOString());
    }
  }

  async needsInitialSetup() {
    return Number((await this.db.prepare('SELECT COUNT(*) AS c FROM users').get()).c || 0) === 0;
  }

  getClientIp(req) {
    if (this.config.trustProxy) {
      const fwd = req.headers['x-forwarded-for'];
      if (typeof fwd === 'string' && fwd.trim()) {
        return fwd.split(',')[0].trim();
      }
    }
    return req.socket?.remoteAddress || '127.0.0.1';
  }

  isHttpsRequest(req) {
    if (this.config.cookieSecure) return true;
    if (this.config.trustProxy && req.headers['x-forwarded-proto'] === 'https') return true;
    return Boolean(req.socket?.encrypted);
  }

  getSessionCookieName(req) {
    return this.isHttpsRequest(req) ? '__Host-aegis_session' : 'aegis_session';
  }

  checkRateLimit(ip) {
    const now = Date.now();
    const record = this.ipAttempts.get(ip);
    if (!record || now - record.windowStart > RATE_WINDOW_MS) {
      return { allowed: true };
    }
    if (record.count >= MAX_IP_ATTEMPTS) {
      const retryAfterSec = Math.ceil((RATE_WINDOW_MS - (now - record.windowStart)) / 1000);
      return { allowed: false, retryAfterSec };
    }
    return { allowed: true };
  }

  recordFailedIpAttempt(ip) {
    const now = Date.now();
    const record = this.ipAttempts.get(ip);
    if (!record || now - record.windowStart > RATE_WINDOW_MS) {
      this.ipAttempts.set(ip, { count: 1, windowStart: now });
    } else {
      record.count += 1;
    }
  }

  clearIpAttempts(ip) {
    this.ipAttempts.delete(ip);
  }

  parseCookies(req) {
    const raw = req.headers.cookie;
    const out = {};
    if (!raw) return out;
    for (const part of raw.split(';')) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k) out[k] = decodeURIComponent(v);
    }
    return out;
  }

  async createSession(user, req) {
    const token = randomToken(32);
    const tokenHash = sha256Hex(token);
    const csrfSecret = randomToken(24);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + this.config.sessionTtlMinutes * 60 * 1000);
    const ipAddress = this.getClientIp(req);
    const userAgent = String(req.headers['user-agent'] || 'unknown').slice(0, 240);

    await this.db.prepare(`
      INSERT INTO sessions (user_id, token_hash, csrf_secret, ip_address, user_agent, expires_at, created_at, last_seen_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(user.id, tokenHash, csrfSecret, ipAddress, userAgent, expiresAt.toISOString(), now.toISOString(), now.toISOString());

    const csrfToken = this.computeCsrfToken(tokenHash, csrfSecret);
    const cookieName = this.getSessionCookieName(req);
    const secureFlag = this.isHttpsRequest(req) ? '; Secure' : '';
    const cookieHeader = `${cookieName}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${this.config.sessionTtlMinutes * 60}${secureFlag}`;

    return { cookieHeader, csrfToken, expiresAt: expiresAt.toISOString() };
  }

  computeCsrfToken(tokenHash, csrfSecret) {
    return hmacSha256Hex(csrfSecret, tokenHash);
  }

  async authenticateRequest(req) {
    const cookies = this.parseCookies(req);
    const token = cookies['__Host-aegis_session'] || cookies['aegis_session'];
    if (!token) return null;

    const tokenHash = sha256Hex(token);
    const row = await this.db.prepare(`
      SELECT
        s.id AS session_id,
        s.token_hash,
        s.csrf_secret,
        s.expires_at,
        u.id AS user_id,
        u.username,
        u.display_name,
        u.role,
        u.totp_enabled,
        u.totp_secret_enc
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?
    `).get(tokenHash);

    if (!row) return null;
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      await this.db.prepare('DELETE FROM sessions WHERE id = ?').run(row.session_id);
      return null;
    }

    await this.db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(new Date().toISOString(), row.session_id);

    return {
      sessionId: row.session_id,
      userId: row.user_id,
      username: row.username,
      displayName: row.display_name,
      role: row.role,
      totpEnabled: Boolean(row.totp_enabled),
      totpSecretEnc: row.totp_secret_enc,
      csrfToken: this.computeCsrfToken(row.token_hash, row.csrf_secret),
    };
  }

  verifyCsrf(req, authContext) {
    const method = req.method?.toUpperCase() || 'GET';
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;
    const provided = req.headers['x-csrf-token'];
    if (!provided || !authContext?.csrfToken) return false;
    return safeTimingEqualHex(String(provided), authContext.csrfToken);
  }

  verifyFetchMetadata(req) {
    const site = req.headers['sec-fetch-site'];
    const mode = req.headers['sec-fetch-mode'];
    if (!site) return true;
    if (site === 'same-origin' || site === 'none') return true;
    if (site === 'cross-site' && mode === 'navigate' && req.method === 'GET') return true;
    return false;
  }

  async verifyStepUp(authContext, { password, totpCode }, decryptFn) {
    const user = await this.db.prepare('SELECT password_hash, totp_enabled, totp_secret_enc FROM users WHERE id = ?').get(authContext.userId);
    if (!user) return false;
    if (user.totp_enabled && user.totp_secret_enc) {
      if (!totpCode) return false;
      const secret = decryptFn(user.totp_secret_enc, this.config.masterKey);
      return verifyTotp(secret, totpCode);
    }
    if (!password) return false;
    return verifyPassword(password, user.password_hash);
  }

  async revokeSession(req) {
    const cookies = this.parseCookies(req);
    const token = cookies['__Host-aegis_session'] || cookies['aegis_session'];
    if (token) {
      await this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256Hex(token));
    }
    const cookieName = this.getSessionCookieName(req);
    const secureFlag = this.isHttpsRequest(req) ? '; Secure' : '';
    return `${cookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`;
  }

  requireRole(authContext, allowedRoles) {
    return Boolean(authContext && allowedRoles.includes(authContext.role));
  }

  async logLoginAttempt(username, ip, success, reason = '') {
    await appendAuditLog(this.db, {
      actorUsername: username || 'unknown',
      actorRole: success ? 'authenticated' : 'anonymous',
      ipAddress: ip,
      action: success ? 'auth.login.success' : 'auth.login.failed',
      targetType: 'session',
      targetId: username || '-',
      status: success ? 'success' : 'failed',
      details: reason ? { reason } : {},
    });
  }
}
