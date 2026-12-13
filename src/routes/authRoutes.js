import {
  hashPassword,
  verifyPassword,
  encryptSecret,
  decryptSecret,
  generateTotpSecret,
  verifyTotp,
  buildOtpAuthUri,
} from '../security/crypto.js';
import QRCode from 'qrcode';
import { validateUsername, validatePasswordStrength } from '../security/validators.js';
import { appendAuditLog } from '../db/auditLog.js';
import { ApiError, sendJson, readJsonBody, requireAuth, requireRole } from './httpHelpers.js';

export async function handleAuthRoutes(req, res, url, ctx) {
  const { db, config, authService } = ctx;
  const ip = authService.getClientIp(req);

  if (req.method === 'GET' && url.pathname === '/api/auth/status') {
    return sendJson(res, 200, {
      needsSetup: await authService.needsInitialSetup(),
      authenticated: Boolean(ctx.auth),
      user: ctx.auth
        ? {
            id: ctx.auth.userId,
            username: ctx.auth.username,
            displayName: ctx.auth.displayName,
            role: ctx.auth.role,
            totpEnabled: ctx.auth.totpEnabled,
          }
        : null,
      csrfToken: ctx.auth?.csrfToken || null,
    });
  }

  // Initial First-Time Admin Setup (only permitted when 0 users exist)
  if (req.method === 'POST' && url.pathname === '/api/auth/setup') {
    if (!(await authService.needsInitialSetup())) {
      throw new ApiError(409, 'Setup awal sudah selesai. Silakan login.');
    }
    const body = await readJsonBody(req);
    const username = String(body.username || '').trim();
    const displayName = String(body.displayName || username).trim().slice(0, 80);
    const password = String(body.password || '');

    if (!validateUsername(username)) {
      throw new ApiError(400, 'Username harus 3-40 karakter alfanumerik/._-');
    }
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) throw new ApiError(400, pwCheck.reason);

    const pwHash = hashPassword(password);
    const now = new Date().toISOString();
    const ins = await db.prepare(`
      INSERT INTO users (username, display_name, password_hash, role, created_at, last_login_at)
      VALUES (?, ?, ?, 'admin', ?, ?)
    `).run(username, displayName, pwHash, now, now);

    const user = await db.prepare('SELECT * FROM users WHERE id = ?').get(Number(ins.lastInsertRowid));
    const sess = await authService.createSession(user, req);
    await appendAuditLog(db, {
      actorUserId: user.id,
      actorUsername: user.username,
      actorRole: 'admin',
      ipAddress: ip,
      action: 'auth.initial_setup',
      targetType: 'user',
      targetId: String(user.id),
      status: 'success',
    });

    return sendJson(
      res,
      201,
      {
        user: { id: user.id, username: user.username, displayName: user.display_name, role: user.role, totpEnabled: false },
        csrfToken: sess.csrfToken,
      },
      { 'Set-Cookie': sess.cookieHeader }
    );
  }

  if (req.method === 'POST' && url.pathname === '/api/auth/login') {
    const rate = authService.checkRateLimit(ip);
    if (!rate.allowed) {
      throw new ApiError(429, `Terlalu banyak percobaan login. Coba lagi dalam ${rate.retryAfterSec} detik.`);
    }

    const body = await readJsonBody(req);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const totpCode = String(body.totpCode || '').trim();

    const user = await db.prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?)').get(username);
    if (!user) {
      authService.recordFailedIpAttempt(ip);
      await authService.logLoginAttempt(username, ip, false, 'unknown_user');
      throw new ApiError(401, 'Username atau password salah');
    }

    if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
      const waitSec = Math.ceil((new Date(user.locked_until).getTime() - Date.now()) / 1000);
      throw new ApiError(423, `Akun terkunci sementara karena percobaan gagal berulang (${waitSec} detik lagi).`);
    }

    if (!verifyPassword(password, user.password_hash)) {
      const attempts = user.failed_attempts + 1;
      const lockUntil = attempts >= 5 ? new Date(Date.now() + 5 * 60 * 1000).toISOString() : null;
      await db.prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(attempts, lockUntil, user.id);
      authService.recordFailedIpAttempt(ip);
      await authService.logLoginAttempt(username, ip, false, 'wrong_password');
      throw new ApiError(401, 'Username atau password salah');
    }

    if (user.totp_enabled && user.totp_secret_enc) {
      if (!totpCode) {
        return sendJson(res, 200, { requiresTotp: true });
      }
      const secret = decryptSecret(user.totp_secret_enc, config.masterKey);
      if (!verifyTotp(secret, totpCode)) {
        authService.recordFailedIpAttempt(ip);
        await authService.logLoginAttempt(username, ip, false, 'invalid_totp');
        throw new ApiError(401, 'Kode TOTP 2FA tidak valid');
      }
    }

    await db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?')
      .run(new Date().toISOString(), user.id);
    authService.clearIpAttempts(ip);
    const sess = await authService.createSession(user, req);
    await authService.logLoginAttempt(user.username, ip, true);

    return sendJson(
      res,
      200,
      {
        user: {
          id: user.id,
          username: user.username,
          displayName: user.display_name,
          role: user.role,
          totpEnabled: Boolean(user.totp_enabled),
        },
        csrfToken: sess.csrfToken,
      },
      { 'Set-Cookie': sess.cookieHeader }
    );
  }

  if (req.method === 'POST' && url.pathname === '/api/auth/logout') {
    const clearCookie = await authService.revokeSession(req);
    if (ctx.auth) {
      await appendAuditLog(db, {
        actorUserId: ctx.auth.userId,
        actorUsername: ctx.auth.username,
        actorRole: ctx.auth.role,
        ipAddress: ip,
        action: 'auth.logout',
        targetType: 'session',
        targetId: String(ctx.auth.sessionId),
      });
    }
    return sendJson(
      res,
      200,
      { ok: true },
      {
        'Set-Cookie': clearCookie,
        'Clear-Site-Data': '"cookies", "storage", "cache"',
      }
    );
  }

  // TOTP 2FA setup & enable
  if (req.method === 'POST' && url.pathname === '/api/auth/totp/setup') {
    requireAuth(ctx);
    const user = await db.prepare('SELECT totp_secret_enc, totp_enabled FROM users WHERE id = ?').get(ctx.auth.userId);
    if (user?.totp_enabled) throw new ApiError(409, '2FA sudah aktif untuk akun ini');
    const secret = user?.totp_secret_enc
      ? decryptSecret(user.totp_secret_enc, config.masterKey)
      : generateTotpSecret();
    if (!user?.totp_secret_enc) {
      const enc = encryptSecret(secret, config.masterKey);
      await db.prepare('UPDATE users SET totp_secret_enc = ? WHERE id = ?').run(enc, ctx.auth.userId);
    }
    const otpauthUri = buildOtpAuthUri({ accountName: ctx.auth.username, issuer: 'AegisWeb', secret });
    const qrCodeDataUrl = await QRCode.toDataURL(otpauthUri, { errorCorrectionLevel: 'Q', margin: 4, width: 360 });
    return sendJson(res, 200, { secret, otpauthUri, qrCodeDataUrl });
  }

  if (req.method === 'POST' && url.pathname === '/api/auth/totp/enable') {
    requireAuth(ctx);
    const body = await readJsonBody(req);
    const user = await db.prepare('SELECT totp_secret_enc FROM users WHERE id = ?').get(ctx.auth.userId);
    if (!user?.totp_secret_enc) throw new ApiError(400, 'Mulai setup TOTP terlebih dahulu');
    const secret = decryptSecret(user.totp_secret_enc, config.masterKey);
    if (!verifyTotp(secret, body.totpCode)) {
      throw new ApiError(400, 'Kode verifikasi 6 digit TOTP tidak cocok');
    }
    await db.prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?').run(ctx.auth.userId);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'auth.totp.enabled',
      targetType: 'user',
      targetId: String(ctx.auth.userId),
    });
    return sendJson(res, 200, { totpEnabled: true });
  }

  if (req.method === 'POST' && url.pathname === '/api/auth/totp/disable') {
    requireAuth(ctx);
    const body = await readJsonBody(req);
    const user = await db.prepare('SELECT password_hash, totp_secret_enc FROM users WHERE id = ?').get(ctx.auth.userId);
    if (!verifyPassword(String(body.password || ''), user.password_hash)) {
      throw new ApiError(403, 'Password salah');
    }
    await db.prepare("UPDATE users SET totp_enabled = 0, totp_secret_enc = '' WHERE id = ?").run(ctx.auth.userId);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'auth.totp.disabled',
      targetType: 'user',
      targetId: String(ctx.auth.userId),
    });
    return sendJson(res, 200, { totpEnabled: false });
  }

  // User RBAC management (Admin only)
  if (req.method === 'GET' && url.pathname === '/api/users') {
    requireRole(ctx, ['admin']);
    const users = await db.prepare(`
      SELECT id, username, display_name, role, totp_enabled, failed_attempts, locked_until, created_at, last_login_at
      FROM users ORDER BY id ASC
    `).all();
    return sendJson(res, 200, { users });
  }

  if (req.method === 'POST' && url.pathname === '/api/users') {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    const username = String(body.username || '').trim();
    const displayName = String(body.displayName || username).trim().slice(0, 80);
    const password = String(body.password || '');
    const role = String(body.role || 'operator');
    if (!validateUsername(username)) throw new ApiError(400, 'Username tidak valid');
    if (!['admin', 'operator', 'auditor'].includes(role)) throw new ApiError(400, 'Role tidak valid');
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) throw new ApiError(400, pwCheck.reason);

    const existing = await db.prepare('SELECT id FROM users WHERE LOWER(username) = LOWER(?)').get(username);
    if (existing) throw new ApiError(409, 'Username sudah digunakan');

    const ins = await db.prepare(`
      INSERT INTO users (username, display_name, password_hash, role, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(username, displayName, hashPassword(password), role, new Date().toISOString());

    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'users.create',
      targetType: 'user',
      targetId: username,
      details: { role },
    });

    return sendJson(res, 201, { id: Number(ins.lastInsertRowid), username, displayName, role });
  }

  const delUserMatch = url.pathname.match(/^\/api\/users\/(\d+)$/);
  if (req.method === 'DELETE' && delUserMatch) {
    requireRole(ctx, ['admin']);
    const targetId = Number(delUserMatch[1]);
    if (targetId === ctx.auth.userId) {
      throw new ApiError(400, 'Tidak bisa menghapus akun yang sedang aktif digunakan');
    }
    const target = await db.prepare('SELECT username FROM users WHERE id = ?').get(targetId);
    if (!target) throw new ApiError(404, 'User tidak ditemukan');
    await db.prepare('DELETE FROM users WHERE id = ?').run(targetId);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'users.delete',
      targetType: 'user',
      targetId: target.username,
    });
    return sendJson(res, 200, { deleted: true });
  }

  return false;
}
