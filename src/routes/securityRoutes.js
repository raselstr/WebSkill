import net from 'node:net';
import { isValidIpOrCidr, parseSafeJson } from '../security/validators.js';
import { executeRemediationAction } from '../services/remediationEngine.js';
import { upsertAlert } from '../services/threatAnalyzer.js';
import { appendAuditLog } from '../db/auditLog.js';
import { lookupGeoIp } from '../services/geoIp.js';
import { ApiError, sendJson, readJsonBody, requireAuth, requireRole, requireStepUp } from './httpHelpers.js';

function ipValue(address) {
  if (net.isIP(address) === 4) {
    return { bits: 32, value: address.split('.').reduce((n, part) => (n << 8n) | BigInt(part), 0n) };
  }
  if (net.isIP(address) !== 6) return null;
  let input = address.toLowerCase().split('%')[0];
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

function networkIncludesAddress(network, address) {
  const [base, prefixText] = network.split('/');
  const candidate = ipValue(address);
  const start = ipValue(base);
  if (!candidate || !start || candidate.bits !== start.bits) return base === address;
  const prefix = prefixText === undefined ? start.bits : Number(prefixText);
  const hostBits = BigInt(start.bits - prefix);
  const mask = ((1n << BigInt(start.bits)) - 1n) ^ ((1n << hostBits) - 1n);
  return (candidate.value & mask) === (start.value & mask);
}

export async function handleSecurityRoutes(req, res, url, ctx) {
  const { db, config, authService } = ctx;
  const ip = authService.getClientIp(req);

  if (req.method === 'GET' && url.pathname === '/api/alerts') {
    requireAuth(ctx);
    const status = url.searchParams.get('status') || '';
    const severity = url.searchParams.get('severity') || '';
    const category = url.searchParams.get('category') || '';

    const where = [];
    const params = [];
    if (status) {
      where.push('status = ?');
      params.push(status);
    }
    if (severity) {
      where.push('severity = ?');
      params.push(severity);
    }
    if (category) {
      where.push('category = ?');
      params.push(category);
    }
    const sql = `
      SELECT * FROM alerts
      ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, last_seen_at DESC
      LIMIT 200
    `;
    const alerts = (await db.prepare(sql).all(...params)).map((a) => {
      const technicalEvidence = parseSafeJson(a.technical_evidence_json, {});
      const sourceIp = technicalEvidence.attackerIp || technicalEvidence.clientAddr || '';
      const location = sourceIp ? lookupGeoIp(sourceIp) : {};
      return {
        ...a,
        technicalEvidence,
        sourceIp,
        sourceLocation: [location.city, location.region, location.country].filter(Boolean).join(', '),
        manualSteps: parseSafeJson(a.manual_steps_json, []),
        autoActions: parseSafeJson(a.auto_actions_json, []),
      };
    });
    return sendJson(res, 200, { alerts });
  }

  const statusMatch = url.pathname.match(/^\/api\/alerts\/(\d+)\/status$/);
  if (req.method === 'PATCH' && statusMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const body = await readJsonBody(req);
    const nextStatus = String(body.status || '');
    if (!['open', 'acknowledged', 'mitigated', 'resolved'].includes(nextStatus)) {
      throw new ApiError(400, 'Status alert tidak valid');
    }
    const alertId = Number(statusMatch[1]);
    const alert = await db.prepare('SELECT id, title FROM alerts WHERE id = ?').get(alertId);
    if (!alert) throw new ApiError(404, 'Alert tidak ditemukan');

    const resolvedAt = nextStatus === 'resolved' || nextStatus === 'mitigated' ? new Date().toISOString() : null;
    await db.prepare('UPDATE alerts SET status = ?, resolved_at = ?, resolved_by = ? WHERE id = ?')
      .run(nextStatus, resolvedAt, resolvedAt ? ctx.auth.username : null, alertId);

    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'alerts.update_status',
      targetType: 'alert',
      targetId: String(alertId),
      details: { nextStatus, title: alert.title },
    });
    return sendJson(res, 200, { id: alertId, status: nextStatus });
  }

  if (req.method === 'POST' && url.pathname === '/api/remediate') {
    requireRole(ctx, ['admin', 'operator']);
    const body = await readJsonBody(req);
    const actionType = String(body.actionType || '').trim();
    const target = String(body.target || '').trim();
    const alertId = body.alertId ? Number(body.alertId) : null;
    const dryRun = Boolean(body.dryRun);

    // High-risk destructive / firewall actions require step-up verification when not dry-run
    const alert = alertId ? await db.prepare('SELECT is_simulation FROM alerts WHERE id = ?').get(alertId) : null;
    const highRiskTypes = ['BLOCK_IP_FIREWALL', 'BLOCK_IP_NPM', 'LOCK_DB_ROLE', 'BLOCK_PORT_UFW', 'TERMINATE_DB_SESSION', 'RESTART_CONTAINER', 'RECOVER_WEBSITE'];
    if (!dryRun && !alert?.is_simulation && highRiskTypes.includes(actionType)) {
      await requireStepUp(ctx, body);
    }

    if (!dryRun && actionType === 'BLOCK_PORT_UFW') {
      const port = Number(target);
      const node = await db.prepare('SELECT mode, ssh_port FROM server_nodes WHERE is_default = 1 LIMIT 1').get();
      const protectedPorts = new Set([22, 80, 443, Number(config.port), Number(node?.ssh_port || 22)]);
      if (protectedPorts.has(port)) {
        throw new ApiError(400, `Port ${port} dilindungi agar koneksi SSH dan dashboard AegisWeb tidak terputus`);
      }
    }

    if (!dryRun && ['BLOCK_IP_FIREWALL', 'BLOCK_IP_NPM'].includes(actionType) && networkIncludesAddress(target, ip)) {
      throw new ApiError(400, 'Alamat IP yang sedang Anda gunakan dilindungi agar sesi dan akses ke dashboard tidak terputus');
    }

    const result = await executeRemediationAction({
      db,
      config,
      actionType,
      target,
      alertId,
      mode: 'manual_trigger',
      dryRun,
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      actorIp: ip,
    });
    // A completed remediation is reported in its JSON status so the UI can
    // show the exact outcome and command output, including recovery failures.
    return sendJson(res, 200, result);
  }

  if (req.method === 'GET' && url.pathname === '/api/blocked-ips') {
    requireAuth(ctx);
    const rows = await db.prepare('SELECT * FROM blocked_ips ORDER BY active DESC, id DESC LIMIT 200').all();
    return sendJson(res, 200, { blockedIps: rows });
  }

  if (req.method === 'POST' && url.pathname === '/api/blocked-ips') {
    requireRole(ctx, ['admin', 'operator']);
    const body = await readJsonBody(req);
    const targetIp = String(body.ipAddress || '').trim();
    if (!isValidIpOrCidr(targetIp)) throw new ApiError(400, 'IP/CIDR tidak valid');
    if (!body.dryRun && networkIncludesAddress(targetIp, ip)) {
      throw new ApiError(400, 'Alamat IP atau jaringan yang sedang Anda gunakan dilindungi agar dashboard tetap dapat diakses');
    }
    if (!body.dryRun) await requireStepUp(ctx, body);
    const actionType = body.scope === 'firewall' ? 'BLOCK_IP_FIREWALL' : 'BLOCK_IP_NPM';
    const result = await executeRemediationAction({
      db,
      config,
      actionType,
      target: targetIp,
      dryRun: Boolean(body.dryRun),
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      actorIp: ip,
    });
    return sendJson(res, result.status === 'failed' ? 400 : 201, result);
  }

  const unblockMatch = url.pathname.match(/^\/api\/blocked-ips\/(\d+)$/);
  if (req.method === 'DELETE' && unblockMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const row = await db.prepare('SELECT * FROM blocked_ips WHERE id = ?').get(Number(unblockMatch[1]));
    if (!row) throw new ApiError(404, 'Entri blocklist tidak ditemukan');
    const result = await executeRemediationAction({
      db,
      config,
      actionType: row.scope === 'npm' ? 'UNBLOCK_IP_NPM' : 'UNBLOCK_IP',
      target: row.ip_address,
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      actorIp: ip,
    });
    return sendJson(res, 200, result);
  }

  // Browser CSP violation telemetry endpoint (unauthenticated browser report-to)
  if (req.method === 'POST' && url.pathname === '/api/csp-report') {
    try {
      const body = await readJsonBody(req, 64 * 1024);
      await upsertAlert(db, {
        dedupeKey: `csp:violation:${ip}`,
        source: 'csp',
        assetType: 'aegisweb',
        assetName: 'AegisWeb UI',
        severity: 'medium',
        category: 'intrusion',
        title: 'Pelanggaran Content-Security-Policy (CSP) Terdeteksi Browser',
        summary: 'Browser melaporkan upaya eksekusi skrip/resource yang diblokir oleh kebijakan CSP.',
        technicalEvidence: body,
        impactDescription: 'Dapat berasal dari ekstensi browser pengguna atau upaya injeksi DOM/XSS.',
        manualSteps: ['Tinjau field `blockedURL` / `sample` pada bukti teknis laporan CSP.'],
        autoActions: [],
      });
    } catch {
      // Malformed report ignored safely
    }
    return sendJson(res, 204, {});
  }

  return false;
}
