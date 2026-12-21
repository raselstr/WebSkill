import { parseSafeJson } from '../security/validators.js';
import { runSecurityDrill, clearSimulationDrills } from '../services/drillSimulator.js';
import { appendAuditLog } from '../db/auditLog.js';
import { sendJson, requireAuth, requireRole, readJsonBody } from './httpHelpers.js';
import { recordPageAccess } from '../services/accessTracker.js';
import { geoIpStatus } from '../services/geoIp.js';

export async function handleDashboardRoutes(req, res, url, ctx) {
  const { db, monitorLoop, authService } = ctx;
  const ip = authService.getClientIp(req);

  if (req.method === 'GET' && url.pathname === '/api/website-health') {
    requireAuth(ctx);
    const websites = await db.prepare(`
      SELECT id, name, url, enabled, last_status, last_http_code, last_error, last_checked_at
      FROM websites WHERE enabled = 1 ORDER BY name ASC
    `).all();
    const issues = websites.filter((w) => ['down', 'degraded'].includes(w.last_status));
    return sendJson(res, 200, {
      monitored: websites.length,
      healthy: websites.filter((w) => w.last_status === 'healthy').length,
      down: websites.filter((w) => w.last_status === 'down').length,
      degraded: websites.filter((w) => w.last_status === 'degraded').length,
      issues,
      checkedAt: new Date().toISOString(),
    });
  }

  if (req.method === 'GET' && url.pathname === '/api/overview') {
    requireAuth(ctx);
    const websites = await db.prepare('SELECT * FROM websites ORDER BY id ASC').all();
    const databases = await db.prepare('SELECT id, name, engine, host, port, db_name, status, security_score, last_checked_at, last_error FROM db_targets ORDER BY id ASC').all();
    const openAlerts = await db.prepare("SELECT * FROM alerts WHERE status = 'open' ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, last_seen_at DESC").all();
    const recentRuns = await db.prepare('SELECT * FROM remediation_runs ORDER BY id DESC LIMIT 10').all();
    const blockedIpsCount = (await db.prepare('SELECT COUNT(*) AS c FROM blocked_ips WHERE active = 1').get()).c;
    const globalRow = await db.prepare("SELECT value_json FROM app_settings WHERE key = 'auto_remediate_global'").get();
    const globalAuto = parseSafeJson(globalRow?.value_json, { enabled: false });
    const monitoredWebsites = websites.filter((w) => Boolean(w.enabled));
    const websiteIssues = monitoredWebsites
      .filter((w) => ['down', 'degraded'].includes(w.last_status))
      .map((w) => ({
        id: w.id,
        name: w.name,
        url: w.url,
        status: w.last_status,
        httpCode: w.last_http_code,
        error: w.last_error,
        containerName: w.container_name || '',
      }));

    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    let penalty = 0;
    for (const a of openAlerts) {
      counts[a.severity] = (counts[a.severity] || 0) + 1;
      const evidence = parseSafeJson(a.technical_evidence_json, {});
      const isConfirmedPostureRisk = !['intrusion', 'web_error'].includes(a.category) &&
        !(a.category === 'db_theft' && evidence.auth_method === 'trust' && ['127.0.0.1', '::1'].includes(evidence.address));
      if (!a.is_simulation && isConfirmedPostureRisk) {
        penalty += a.severity === 'critical' ? 22 : a.severity === 'high' ? 12 : a.severity === 'medium' ? 5 : 2;
      }
    }
    const postureScore = Math.max(10, 100 - penalty);

    return sendJson(res, 200, {
      postureScore,
      postureScoreBasis: 'Skor merangkum risiko konfigurasi dan keamanan yang terdeteksi. Percobaan serangan yang ditolak dan gangguan HTTP ditampilkan sebagai insiden terpisah, bukan dianggap sebagai bukti website berhasil ditembus.',
      alertCounts: counts,
      openAlertsCount: openAlerts.length,
      simulationCount: openAlerts.filter((a) => a.is_simulation).length,
      websitesSummary: {
        total: monitoredWebsites.length,
        registered: websites.length,
        monitored: monitoredWebsites.length,
        healthy: monitoredWebsites.filter((w) => w.last_status === 'healthy').length,
        degraded: monitoredWebsites.filter((w) => w.last_status === 'degraded').length,
        down: monitoredWebsites.filter((w) => w.last_status === 'down').length,
        issues: websiteIssues,
      },
      databasesSummary: {
        total: databases.length,
        connected: databases.filter((d) => d.status === 'connected').length,
      },
      blockedIpsCount,
      autoRemediateEnabled: Boolean(globalAuto?.enabled),
      lastScanSummary: monitorLoop.lastSummary,
      topAlerts: openAlerts.slice(0, 8).map((a) => ({
        ...a,
        technicalEvidence: parseSafeJson(a.technical_evidence_json, {}),
        manualSteps: parseSafeJson(a.manual_steps_json, []),
        autoActions: parseSafeJson(a.auto_actions_json, []),
      })),
      recentRuns,
      websites,
      databases,
    });
  }

  if (req.method === 'GET' && url.pathname === '/api/live-status') {
    requireAuth(ctx);
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const activeSince = new Date(Date.now() - 5 * 60 * 1000).toISOString();
    const [websites, checkStats, latestRun, monitorRuns, visitors, visitorStats, activeStats] = await Promise.all([
      db.prepare('SELECT id, name, url, npm_proxy_id, check_interval_sec, enabled, last_status, last_http_code, last_latency_ms, last_error, last_checked_at FROM websites ORDER BY name ASC').all(),
      db.prepare(`SELECT website_id, COUNT(*) AS checks, SUM(ok) AS up_checks, MAX(checked_at) AS last_checked
        FROM website_checks WHERE checked_at >= ? GROUP BY website_id`).all(since),
      db.prepare('SELECT * FROM monitor_runs ORDER BY finished_at DESC LIMIT 1').get(),
      db.prepare('SELECT * FROM monitor_runs WHERE finished_at >= ? ORDER BY finished_at DESC LIMIT 120').all(since),
      db.prepare(`SELECT source, asset_name, client_ip, username, method, path, http_status, referer,
        user_agent, country, region, city, latitude, longitude, accessed_at
        FROM access_events WHERE accessed_at >= ? ORDER BY accessed_at DESC LIMIT 300`).all(since),
      db.prepare(`SELECT COUNT(*) AS requests, COUNT(DISTINCT visitor_key) AS visitors
        FROM access_events WHERE accessed_at >= ?`).get(since),
      db.prepare(`SELECT COUNT(DISTINCT visitor_key) AS visitors FROM access_events WHERE accessed_at >= ?`).get(activeSince),
    ]);
    const websiteByProxyId = new Map();
    for (const site of websites) {
      if (site.npm_proxy_id !== null && site.npm_proxy_id !== undefined) {
        websiteByProxyId.set(String(site.npm_proxy_id), site);
      }
    }
    const visitorEvents = visitors.map((event) => {
      const proxyMatch = String(event.asset_name || '').match(/^proxy-host-(\d+)(?:_access)?$/i);
      const mappedWebsite = proxyMatch ? websiteByProxyId.get(proxyMatch[1]) : null;
      return {
        ...event,
        website_name: mappedWebsite?.name || (proxyMatch ? `Proxy Host ${proxyMatch[1]}` : event.asset_name || event.source),
        website_url: mappedWebsite?.url || '',
      };
    });
    const statsByWebsite = new Map(checkStats.map((row) => [Number(row.website_id), row]));
    const websiteHealth = websites.map((site) => {
      const stats = statsByWebsite.get(Number(site.id));
      const checks = Number(stats?.checks || 0);
      const upChecks = Number(stats?.up_checks || 0);
      const lastChecked = stats?.last_checked || site.last_checked_at;
      const isStale = !lastChecked || Date.now() - new Date(lastChecked).getTime() > Math.max(120, Number(site.check_interval_sec || 30) * 3) * 1000;
      return {
        ...site,
        checks24h: checks,
        uptimePercent24h: checks ? Number(((upChecks / checks) * 100).toFixed(2)) : null,
        lastChecked24h: lastChecked,
        liveStatus: !site.enabled ? 'inactive' : isStale ? 'stale' : site.last_status,
      };
    });
    return sendJson(res, 200, {
      generatedAt: new Date().toISOString(),
      storageDatabase: { engine: 'PostgreSQL', status: 'connected' },
      monitoringStartedAt: monitorLoop.startedAt,
      monitorRunning: monitorLoop.running,
      latestRun,
      monitorRuns,
      websites: websiteHealth,
      visitors: visitorEvents,
      accessSummary: {
        requests24h: Number(visitorStats?.requests || 0),
        uniqueVisitors24h: Number(visitorStats?.visitors || 0),
        visitorsOnline: Number(activeStats?.visitors || 0),
      },
      geoIp: geoIpStatus(),
      retentionHours: 24,
    });
  }

  if (req.method === 'POST' && url.pathname === '/api/access-events') {
    requireAuth(ctx);
    const body = await readJsonBody(req, 8 * 1024);
    const pagePath = String(body.path || '');
    if (!pagePath.startsWith('/') || pagePath.length > 300) return sendJson(res, 400, { error: 'Nama halaman tidak valid' });
    await recordPageAccess(db, {
      source: 'aegisweb',
      assetName: 'AegisWeb Control Center',
      ip,
      username: ctx.auth.username,
      method: 'VIEW',
      path: pagePath,
      referer: req.headers.referer || '',
      userAgent: req.headers['user-agent'] || '',
    });
    return sendJson(res, 204, {});
  }

  if (req.method === 'POST' && url.pathname === '/api/scan-now') {
    requireRole(ctx, ['admin', 'operator']);
    const summary = await monitorLoop.runFullScan();
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'monitor.scan_now',
      targetType: 'system',
      targetId: 'all',
      details: summary || {},
    });
    return sendJson(res, 200, { summary });
  }

  if (req.method === 'POST' && url.pathname === '/api/drill/run') {
    requireRole(ctx, ['admin', 'operator']);
    const result = await runSecurityDrill(db);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'drill.run',
      targetType: 'simulation',
      targetId: 'security_drill',
      details: result,
    });
    return sendJson(res, 200, result);
  }

  if (req.method === 'DELETE' && url.pathname === '/api/drill/clear') {
    requireRole(ctx, ['admin', 'operator']);
    const result = await clearSimulationDrills(db);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'drill.clear',
      targetType: 'simulation',
      targetId: 'security_drill',
      details: result,
    });
    return sendJson(res, 200, result);
  }

  return false;
}
