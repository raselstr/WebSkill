import { validateSafeHttpUrl, validateContainerName, parseSafeJson } from '../security/validators.js';
import { probeWebsite } from '../services/httpMonitor.js';
import { collectNpmAndNginxState, generateNginxSecuritySnippet } from '../collectors/nginxCollector.js';
import { executeRemediationAction } from '../services/remediationEngine.js';
import { appendAuditLog } from '../db/auditLog.js';
import { importProxyWebsites } from '../services/websiteDiscovery.js';
import { ApiError, sendJson, readJsonBody, requireAuth, requireRole, requireStepUp } from './httpHelpers.js';

export async function handleWebsiteRoutes(req, res, url, ctx) {
  const { db, config, authService } = ctx;
  const ip = authService.getClientIp(req);

  if (req.method === 'GET' && url.pathname === '/api/websites') {
    requireAuth(ctx);
    const rows = (await db.prepare('SELECT * FROM websites ORDER BY id ASC').all()).map((w) => ({
      ...w,
      headersDetail: parseSafeJson(w.headers_detail_json, {}),
    }));
    return sendJson(res, 200, { websites: rows });
  }

  if (req.method === 'POST' && url.pathname === '/api/websites') {
    requireRole(ctx, ['admin', 'operator']);
    const body = await readJsonBody(req);
    const name = String(body.name || '').trim().slice(0, 80);
    const containerName = String(body.containerName || '').trim();
    const appType = String(body.appType || 'web').trim().slice(0, 32);
    if (!name) throw new ApiError(400, 'Nama website wajib diisi');
    const urlCheck = validateSafeHttpUrl(body.url);
    if (!urlCheck.ok) throw new ApiError(400, urlCheck.reason);
    if (containerName && !validateContainerName(containerName)) {
      throw new ApiError(400, 'Nama container tidak valid');
    }

    const existing = await db.prepare('SELECT id FROM websites WHERE url = ?').get(urlCheck.url);
    if (existing) throw new ApiError(409, 'URL website tersebut sudah terdaftar');

    const defaultNode = await db.prepare('SELECT id FROM server_nodes WHERE is_default = 1 LIMIT 1').get();
    const ins = await db.prepare(`
      INSERT INTO websites (node_id, name, url, domain, container_name, app_type, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(defaultNode?.id || null, name, urlCheck.url, urlCheck.domain, containerName, appType, new Date().toISOString());

    const site = await db.prepare('SELECT * FROM websites WHERE id = ?').get(Number(ins.lastInsertRowid));
    const probe = await probeWebsite(site, db);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'websites.create',
      targetType: 'website',
      targetId: String(site.id),
      details: { name, url: urlCheck.url, containerName },
    });

    return sendJson(res, 201, { website: await db.prepare('SELECT * FROM websites WHERE id = ?').get(site.id), probe });
  }

  const probeMatch = url.pathname.match(/^\/api\/websites\/(\d+)\/probe$/);
  if (req.method === 'POST' && probeMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const site = await db.prepare('SELECT * FROM websites WHERE id = ?').get(Number(probeMatch[1]));
    if (!site) throw new ApiError(404, 'Website tidak ditemukan');
    const probe = await probeWebsite(site, db);
    return sendJson(res, 200, { website: await db.prepare('SELECT * FROM websites WHERE id = ?').get(site.id), probe });
  }

  const checksMatch = url.pathname.match(/^\/api\/websites\/(\d+)\/checks$/);
  if (req.method === 'GET' && checksMatch) {
    requireAuth(ctx);
    const checks = await db.prepare('SELECT * FROM website_checks WHERE website_id = ? ORDER BY id DESC LIMIT 40').all(Number(checksMatch[1]));
    return sendJson(res, 200, { checks });
  }

  const delMatch = url.pathname.match(/^\/api\/websites\/(\d+)$/);
  if (req.method === 'DELETE' && delMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const siteId = Number(delMatch[1]);
    const site = await db.prepare('SELECT * FROM websites WHERE id = ?').get(siteId);
    if (!site) throw new ApiError(404, 'Website tidak ditemukan');
    await db.prepare('DELETE FROM websites WHERE id = ?').run(siteId);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'websites.delete',
      targetType: 'website',
      targetId: site.name,
    });
    return sendJson(res, 200, { deleted: true });
  }

  // Nginx & Nginx Proxy Manager overview + snippet
  if (req.method === 'GET' && url.pathname === '/api/nginx/overview') {
    requireAuth(ctx);
    const defaultNode = await db.prepare('SELECT * FROM server_nodes WHERE is_default = 1 LIMIT 1').get();
    const state = await collectNpmAndNginxState(defaultNode, db);
    const activeBlocked = (await db.prepare('SELECT ip_address FROM blocked_ips WHERE active = 1').all()).map((r) => r.ip_address);
    return sendJson(res, 200, {
      ...state,
      securitySnippet: generateNginxSecuritySnippet(activeBlocked),
    });
  }

  if (req.method === 'POST' && url.pathname === '/api/websites/discover') {
    requireRole(ctx, ['admin', 'operator']);
    const defaultNode = await db.prepare('SELECT * FROM server_nodes WHERE is_default = 1 LIMIT 1').get();
    const state = await collectNpmAndNginxState(defaultNode, db);
    const added = await importProxyWebsites(db, defaultNode, state.proxyHosts || []);

    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'websites.discover_npm',
      targetType: 'website',
      targetId: 'npm',
      details: { added, foundProxyHosts: (state.proxyHosts || []).length },
    });

    return sendJson(res, 200, { added, proxyHostsFound: (state.proxyHosts || []).length });
  }

  if (req.method === 'POST' && url.pathname === '/api/nginx/harden') {
    requireRole(ctx, ['admin', 'operator']);
    const body = await readJsonBody(req);
    if (!body.dryRun) await requireStepUp(ctx, body);
    const result = await executeRemediationAction({
      db,
      config,
      actionType: 'APPLY_NGINX_HARDENING',
      target: String(body.domain || 'nginx-global'),
      dryRun: Boolean(body.dryRun),
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      actorIp: ip,
    });
    return sendJson(res, 200, result);
  }

  return false;
}
