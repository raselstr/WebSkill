import { isValidIpOrCidr, parseSafeJson } from '../security/validators.js';
import { appendAuditLog, verifyAuditChain } from '../db/auditLog.js';
import { ApiError, sendJson, readJsonBody, requireAuth, requireRole } from './httpHelpers.js';

export async function handlePlaybookRoutes(req, res, url, ctx) {
  const { db, authService } = ctx;
  const ip = authService.getClientIp(req);

  if (req.method === 'GET' && url.pathname === '/api/playbooks') {
    requireAuth(ctx);
    const playbooks = await db.prepare('SELECT * FROM playbooks ORDER BY id ASC').all();
    const globalRow = await db.prepare("SELECT value_json FROM app_settings WHERE key = 'auto_remediate_global'").get();
    const allowlistRow = await db.prepare("SELECT value_json FROM app_settings WHERE key = 'ip_allowlist'").get();
    const globalAuto = parseSafeJson(globalRow?.value_json, { enabled: false });
    const allowlist = parseSafeJson(allowlistRow?.value_json, ['127.0.0.1', '::1']);
    return sendJson(res, 200, {
      globalEnabled: Boolean(globalAuto?.enabled),
      allowlist,
      playbooks,
    });
  }

  if (req.method === 'PUT' && url.pathname === '/api/playbooks/global') {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    const enabled = Boolean(body.enabled);
    await db.prepare(`
      INSERT INTO app_settings (key, value_json, updated_at) VALUES ('auto_remediate_global', ?, ?)
      ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
    `).run(JSON.stringify({ enabled }), new Date().toISOString());

    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'playbooks.global_toggle',
      targetType: 'setting',
      targetId: 'auto_remediate_global',
      details: { enabled },
    });
    return sendJson(res, 200, { enabled });
  }

  const pbPatch = url.pathname.match(/^\/api\/playbooks\/(\d+)$/);
  if (req.method === 'PATCH' && pbPatch) {
    requireRole(ctx, ['admin']);
    const id = Number(pbPatch[1]);
    const pb = await db.prepare('SELECT * FROM playbooks WHERE id = ?').get(id);
    if (!pb) throw new ApiError(404, 'Playbook tidak ditemukan');
    const body = await readJsonBody(req);
    const enabled = body.enabled !== undefined ? (body.enabled ? 1 : 0) : pb.enabled;
    const dryRun = body.dryRun !== undefined ? (body.dryRun ? 1 : 0) : pb.dry_run;
    const threshold = body.thresholdCount !== undefined ? Math.max(1, Math.min(500, Number(body.thresholdCount))) : pb.threshold_count;

    await db.prepare('UPDATE playbooks SET enabled = ?, dry_run = ?, threshold_count = ? WHERE id = ?')
      .run(enabled, dryRun, threshold, id);

    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'playbooks.update',
      targetType: 'playbook',
      targetId: pb.code,
      details: { enabled: Boolean(enabled), dryRun: Boolean(dryRun), threshold },
    });
    return sendJson(res, 200, await db.prepare('SELECT * FROM playbooks WHERE id = ?').get(id));
  }

  if (req.method === 'PUT' && url.pathname === '/api/settings/allowlist') {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    const list = Array.isArray(body.allowlist) ? body.allowlist.map((s) => String(s).trim()).filter(Boolean) : [];
    for (const item of list) {
      if (!isValidIpOrCidr(item)) throw new ApiError(400, `IP/CIDR allowlist tidak valid: ${item}`);
    }
    const merged = [...new Set(['127.0.0.1', '::1', ...list])];
    await db.prepare(`
      INSERT INTO app_settings (key, value_json, updated_at) VALUES ('ip_allowlist', ?, ?)
      ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
    `).run(JSON.stringify(merged), new Date().toISOString());

    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'settings.update_allowlist',
      targetType: 'setting',
      targetId: 'ip_allowlist',
      details: { count: merged.length },
    });
    return sendJson(res, 200, { allowlist: merged });
  }

  if (req.method === 'GET' && url.pathname === '/api/remediation-runs') {
    requireAuth(ctx);
    const runs = await db.prepare('SELECT * FROM remediation_runs ORDER BY id DESC LIMIT 100').all();
    return sendJson(res, 200, { runs });
  }

  if (req.method === 'GET' && url.pathname === '/api/audit-logs') {
    requireAuth(ctx);
    const logs = (await db.prepare('SELECT * FROM audit_logs ORDER BY seq DESC LIMIT 150').all()).map((l) => ({
      ...l,
      details: parseSafeJson(l.details_json, {}),
    }));
    return sendJson(res, 200, { logs });
  }

  if (req.method === 'GET' && url.pathname === '/api/audit-logs/verify') {
    requireAuth(ctx);
    const integrity = await verifyAuditChain(db);
    return sendJson(res, 200, integrity);
  }

  return false;
}
