import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { createConfig, ROOT_DIR } from './config.js';
import { initDatabase } from './db/database.js';
import { decryptSecret, generateNonce } from './security/crypto.js';
import { AuthService } from './security/auth.js';
import { MonitorLoop } from './services/monitorLoop.js';
import { ApiError, sendJson } from './routes/httpHelpers.js';
import { handleAuthRoutes } from './routes/authRoutes.js';
import { handleDashboardRoutes } from './routes/dashboardRoutes.js';
import { handleWebsiteRoutes } from './routes/websiteRoutes.js';
import { handleSecurityRoutes } from './routes/securityRoutes.js';
import { handleDatabaseRoutes } from './routes/databaseRoutes.js';
import { handleAssetBackupRoutes } from './routes/assetBackupRoutes.js';
import { handleInfraRoutes } from './routes/infraRoutes.js';
import { handlePlaybookRoutes } from './routes/playbookRoutes.js';
import { handleNpmConsoleRoutes } from './routes/npmConsoleRoutes.js';
import { initializeGeoIp } from './services/geoIp.js';
import { recordPageAccess } from './services/accessTracker.js';

const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function applySecurityHeaders(res, nonce) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), geolocation=(), microphone=()');
  res.setHeader('Reporting-Endpoints', 'main-endpoint="/api/csp-report"');
  res.setHeader('Vary', 'Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site');
  if (nonce) {
    res.setHeader(
      'Content-Security-Policy',
      [
        "default-src 'self'",
        `script-src 'nonce-${nonce}' 'strict-dynamic' 'self' 'report-sample'`,
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
        "require-trusted-types-for 'script'",
        'report-to main-endpoint',
      ].join('; ')
    );
  }
}

export function createAppServer(overrides = {}) {
  const config = createConfig(overrides);
  let db;
  let authService;
  let monitorLoop;

  const indexTemplatePath = path.join(PUBLIC_DIR, 'index.html');

  const routeHandlers = [
    handleAuthRoutes,
    handleDashboardRoutes,
    handleWebsiteRoutes,
    handleSecurityRoutes,
    handleDatabaseRoutes,
    handleAssetBackupRoutes,
    handleInfraRoutes,
    handlePlaybookRoutes,
  ];

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

      // Fetch Metadata cross-site defense before authentication
      if (!authService.verifyFetchMetadata(req)) {
        applySecurityHeaders(res, null);
        return sendJson(res, 403, { error: 'Ditolak oleh kebijakan Fetch Metadata (cross-site tidak diizinkan)' });
      }

      if (url.pathname === '/healthz') {
        applySecurityHeaders(res, null);
        return sendJson(res, 200, { status: 'ok', service: 'aegisweb' });
      }

      if (url.pathname === '/npm-console' || url.pathname.startsWith('/npm-console/')) {
        applySecurityHeaders(res, null);
        const ctx = { db, config, authService, auth: null, decryptSecret };
        const handled = await handleNpmConsoleRoutes(req, res, url, ctx);
        if (handled !== false) return;
      }

      if (url.pathname.startsWith('/api/')) {
        applySecurityHeaders(res, null);
        const auth = await authService.authenticateRequest(req);
        const isPreAuthRoute =
          url.pathname === '/api/auth/login' ||
          url.pathname === '/api/auth/setup' ||
          url.pathname === '/api/auth/logout' ||
          url.pathname === '/api/csp-report';

        if (!isPreAuthRoute && req.method !== 'GET' && req.method !== 'HEAD') {
          if (!auth) throw new ApiError(401, 'Autentikasi diperlukan');
          if (!authService.verifyCsrf(req, auth)) {
            throw new ApiError(403, 'Token CSRF tidak valid atau hilang');
          }
        }

        const ctx = { db, config, authService, monitorLoop, auth, decryptSecret };
        for (const handler of routeHandlers) {
          const handled = await handler(req, res, url, ctx);
          if (handled !== false) return;
        }
        return sendJson(res, 404, { error: 'Endpoint API tidak ditemukan' });
      }

      // Static frontend serving
      const reqPath = url.pathname === '/' ? '/index.html' : url.pathname;
      const resolved = path.resolve(PUBLIC_DIR, '.' + reqPath);
      if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== indexTemplatePath) {
        applySecurityHeaders(res, null);
        return sendJson(res, 403, { error: 'Forbidden' });
      }

      if (resolved === indexTemplatePath || (!fs.existsSync(resolved) && !path.extname(reqPath))) {
        if (req.method === 'GET' && db) {
          const pageAuth = await authService.authenticateRequest(req);
          await recordPageAccess(db, {
            source: 'aegisweb', assetName: 'AegisWeb Control Center', ip: authService.getClientIp(req),
            username: pageAuth?.username || null, method: 'GET', path: url.pathname,
            referer: req.headers.referer || '', userAgent: req.headers['user-agent'] || '',
          });
        }
        const nonce = generateNonce();
        applySecurityHeaders(res, nonce);
        const html = fs.readFileSync(indexTemplatePath, 'utf8').replaceAll('__AEGIS_NONCE__', nonce);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(html);
        return;
      }

      if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
        applySecurityHeaders(res, null);
        return sendJson(res, 404, { error: 'File tidak ditemukan' });
      }

      const ext = path.extname(resolved).toLowerCase();
      const mime = MIME_TYPES[ext] || 'application/octet-stream';
      applySecurityHeaders(res, null);
      res.writeHead(200, { 'Content-Type': mime, 'Cache-Control': 'no-cache' });
      fs.createReadStream(resolved).pipe(res);
    } catch (err) {
      if (res.headersSent || res.writableEnded) {
        if (!res.writableEnded) res.destroy(err);
        return;
      }
      if (err instanceof ApiError) {
        return sendJson(res, err.status, { error: err.message, ...(err.details || {}) });
      }
      console.error('[AegisWeb Error]', err);
      return sendJson(res, 500, { error: 'Terjadi kesalahan internal server' });
    }
  });

  return {
    server,
    get db() { return db; },
    config,
    get authService() { return authService; },
    get monitorLoop() { return monitorLoop; },
    async start() {
      db = await initDatabase(config);
      await initializeGeoIp(config.geoIpDbPath);
      authService = new AuthService(db, config);
      await authService.initialize();
      monitorLoop = new MonitorLoop(db, config);
      await new Promise((resolve, reject) => {
        server.listen(config.port, config.host, () => {
          monitorLoop.start();
          resolve(server);
        });
        server.once('error', reject);
      });
      return server;
    },
    async stop() {
      await monitorLoop?.stop();
      if (!server.listening) {
        if (db) await db.close();
        return;
      }
      return new Promise((resolve) => {
        server.close(async () => {
          try {
            await db?.close();
          } catch {
            // already closed
          }
          resolve();
        });
      });
    },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const app = createAppServer();
  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    await app.stop();
    process.exit(0);
  };
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
  app.start().then(() => {
    const addr = app.server.address();
    console.log(`AegisWeb Control Center listening on http://${addr.address}:${addr.port}`);
  });
}
