import http from 'node:http';
import { appendAuditLog } from '../db/auditLog.js';
import { sendJson } from './httpHelpers.js';

const PREFIX = '/npm-console';
const UPSTREAM_HOST = 'npm';
const UPSTREAM_PORT = 81;
const REWRITABLE_CONTENT_TYPES = /(?:text\/html|javascript|text\/css)/i;
const MAX_REWRITE_BYTES = 16 * 1024 * 1024;
const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

function rewriteNpmBody(contentType, body) {
  let text = body.toString('utf8');

  if (/text\/html/i.test(contentType)) {
    text = text.replace(/\b(src|href|action)=(['"])\/(?!\/)/gi, `$1=$2${PREFIX}/`);
  }

  if (/javascript/i.test(contentType)) {
    // NPM's frontend uses root-relative routes and API URLs. Prefix those paths
    // so its UI stays inside this authenticated WebSkill route.
    text = text.replace(
      /(['`])\/(api|access|audit-log|certificates|images|locale|nginx|reports|settings|tokens|users|version)(?=\/|[?#]|['`])/g,
      `$1${PREFIX}/$2`
    );
    text = text.replace(/(\b(?:path|to)\s*:\s*['`])\/(?=['`])/g, `$1${PREFIX}/`);
  }

  if (/css/i.test(contentType)) {
    text = text.replace(/url\((\s*['"]?)\/(?!\/)/gi, `url($1${PREFIX}/`);
    text = text.replace(/@import\s+(['"])\/(?!\/)/gi, `@import $1${PREFIX}/`);
  }

  return Buffer.from(text);
}

function getExternalOrigin(req) {
  const forwardedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const forwardedProto = String(req.headers['x-forwarded-proto'] || (req.socket.encrypted ? 'https' : 'http'))
    .split(',')[0]
    .trim()
    .toLowerCase();
  if (!forwardedHost || !['http', 'https'].includes(forwardedProto)) return null;
  return `${forwardedProto}://${forwardedHost}`;
}

function isSameOriginMutation(req, expectedOrigin) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return true;
  if (!expectedOrigin) return false;

  const source = req.headers.origin || req.headers.referer;
  if (!source) return false;
  try {
    return new URL(source).origin === expectedOrigin;
  } catch {
    return false;
  }
}

function rewriteLocation(location, externalOrigin) {
  if (!location) return location;
  if (location === PREFIX || location.startsWith(`${PREFIX}/`)) return location;
  if (location.startsWith('/') && !location.startsWith('//')) return `${PREFIX}${location}`;

  try {
    const parsed = new URL(location);
    if (parsed.hostname === UPSTREAM_HOST && Number(parsed.port || 80) === UPSTREAM_PORT) {
      return `${externalOrigin || ''}${PREFIX}${parsed.pathname}${parsed.search}${parsed.hash}`;
    }
  } catch {
    // Keep non-URL Location values unchanged.
  }
  return location;
}

function proxyHeaders(req, externalOrigin) {
  const headers = { ...req.headers };
  for (const name of ['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade']) {
    delete headers[name];
  }

  const externalHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const externalProto = externalOrigin?.split(':')[0] || 'http';
  headers.host = externalHost || `${UPSTREAM_HOST}:${UPSTREAM_PORT}`;
  headers['x-forwarded-host'] = externalHost;
  headers['x-forwarded-proto'] = externalProto;
  headers['x-forwarded-prefix'] = PREFIX;
  headers['accept-encoding'] = 'identity';
  return headers;
}

function responseHeaders(upstreamHeaders, externalOrigin) {
  const headers = { ...upstreamHeaders };
  for (const name of ['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade']) {
    delete headers[name];
  }
  if (headers.location) headers.location = rewriteLocation(headers.location, externalOrigin);

  headers['x-content-type-options'] = 'nosniff';
  headers['x-frame-options'] = 'DENY';
  headers['referrer-policy'] = 'same-origin';
  headers['cache-control'] = 'no-store';
  return headers;
}

function sendUpstreamResponse(req, res, upstreamResponse, externalOrigin) {
  const headers = responseHeaders(upstreamResponse.headers, externalOrigin);
  const contentType = String(headers['content-type'] || '');

  if (!REWRITABLE_CONTENT_TYPES.test(contentType) || req.method === 'HEAD') {
    res.writeHead(upstreamResponse.statusCode || 502, headers);
    upstreamResponse.pipe(res);
    return;
  }

  delete headers['content-length'];
  delete headers.etag;
  const chunks = [];
  let bytes = 0;
  upstreamResponse.on('data', (chunk) => {
    bytes += chunk.length;
    if (bytes > MAX_REWRITE_BYTES) {
      upstreamResponse.destroy(new Error('Respons NPM terlalu besar untuk diproses'));
      return;
    }
    chunks.push(chunk);
  });
  upstreamResponse.on('end', () => {
    const rewritten = rewriteNpmBody(contentType, Buffer.concat(chunks));
    res.writeHead(upstreamResponse.statusCode || 502, headers);
    res.end(rewritten);
  });
  upstreamResponse.on('error', (error) => {
    if (res.headersSent) return res.destroy(error);
    sendJson(res, 502, { error: 'Respons konsol NPM tidak dapat diproses' });
  });
}

export async function handleNpmConsoleRoutes(req, res, url, ctx) {
  if (url.pathname !== PREFIX && !url.pathname.startsWith(`${PREFIX}/`)) return false;

  const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
  if (fetchSite && !['same-origin', 'none'].includes(fetchSite)) {
    return sendJson(res, 403, { error: 'Konsol NPM hanya bisa dibuka dari sesi WebSkill yang sama' });
  }

  if (url.pathname === PREFIX) {
    res.writeHead(308, { Location: `${PREFIX}/${url.search}` });
    res.end();
    return true;
  }

  const auth = await ctx.authService.authenticateRequest(req);
  if (!auth) {
    return sendJson(res, 401, { error: 'Login admin WebSkill diperlukan untuk membuka konsol NPM' });
  }
  if (auth.role !== 'admin') {
    return sendJson(res, 403, { error: 'Konsol NPM hanya tersedia untuk admin WebSkill' });
  }
  if (!ALLOWED_METHODS.has(req.method)) {
    return sendJson(res, 405, { error: 'Metode HTTP tidak diizinkan' }, { Allow: [...ALLOWED_METHODS].join(', ') });
  }

  const externalOrigin = getExternalOrigin(req);
  if (!isSameOriginMutation(req, externalOrigin)) {
    return sendJson(res, 403, { error: 'Permintaan perubahan konsol NPM harus berasal dari WebSkill' });
  }

  const upstreamPath = url.pathname.slice(PREFIX.length) || '/';
  const requestPath = `${upstreamPath}${url.search}`;
  const shouldAuditOpen = ['GET', 'HEAD'].includes(req.method) && upstreamPath === '/';
  if (shouldAuditOpen) {
    try {
      await appendAuditLog(ctx.db, {
        actorUserId: auth.userId,
        actorUsername: auth.username,
        actorRole: auth.role,
        ipAddress: ctx.authService.getClientIp(req),
        action: 'npm.console.open',
        targetType: 'service',
        targetId: 'nginx-proxy-manager',
      });
    } catch (error) {
      console.error('[NPM Console Audit Error]', error);
    }
  }

  const upstream = http.request(
    {
      hostname: UPSTREAM_HOST,
      port: UPSTREAM_PORT,
      path: requestPath,
      method: req.method,
      headers: proxyHeaders(req, externalOrigin),
      timeout: 120_000,
    },
    (upstreamResponse) => sendUpstreamResponse(req, res, upstreamResponse, externalOrigin)
  );

  upstream.on('timeout', () => upstream.destroy(new Error('Koneksi ke NPM timeout')));
  upstream.on('error', (error) => {
    if (res.headersSent) return res.destroy(error);
    console.error('[NPM Console Proxy Error]', error.message);
    sendJson(res, 502, { error: 'NPM tidak dapat dijangkau dari WebSkill' });
  });
  req.on('aborted', () => upstream.destroy());
  res.on('close', () => {
    if (!res.writableEnded) upstream.destroy();
  });
  req.pipe(upstream);
  return true;
}
