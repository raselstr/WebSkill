export class ApiError extends Error {
  constructor(status, message, details = null) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

export function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Cross-Origin-Resource-Policy': 'same-origin',
    ...extraHeaders,
  });
  res.end(body);
}

export async function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        req.destroy();
        reject(new ApiError(413, 'Payload terlalu besar (maksimal 1 MB)'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8');
      try {
        const parsed = JSON.parse(raw);
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(new ApiError(400, 'Body JSON harus berupa object'));
        }
        resolve(parsed);
      } catch {
        reject(new ApiError(400, 'Format JSON tidak valid'));
      }
    });
    req.on('error', (err) => reject(new ApiError(400, err.message)));
  });
}

export function requireAuth(ctx) {
  if (!ctx.auth) throw new ApiError(401, 'Sesi autentikasi tidak valid atau berakhir');
}

export function requireRole(ctx, roles) {
  requireAuth(ctx);
  if (!roles.includes(ctx.auth.role)) {
    throw new ApiError(403, `Akses ditolak. Membutuhkan role: ${roles.join(' / ')}`);
  }
}

export async function requireStepUp(ctx, body) {
  requireAuth(ctx);
  const ok = await ctx.authService.verifyStepUp(
    ctx.auth,
    { password: body.confirmPassword, totpCode: body.confirmTotp },
    ctx.decryptSecret
  );
  if (!ok) {
    throw new ApiError(
      403,
      ctx.auth.totpEnabled
        ? 'Verifikasi Step-Up 2FA (Kode TOTP 6 digit) wajib diisi dan valid untuk aksi berisiko tinggi ini'
        : 'Konfirmasi password Anda wajib diisi untuk aksi berisiko tinggi ini',
      { stepUpRequired: true, totpEnabled: ctx.auth.totpEnabled }
    );
  }
}
