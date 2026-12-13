import { createHash } from 'node:crypto';
import { parseNginxAccessLine } from './threatAnalyzer.js';
import { lookupGeoIp, normalizeIp } from './geoIp.js';

let lastPruneAt = 0;

export async function recordPageAccess(db, { source, assetName = '', ip, username = null, method = 'GET', path = '/', status = null, referer = '', userAgent = '', accessedAt = null }) {
  const clientIp = normalizeIp(ip);
  const safePath = safeUrlPath(path);
  const safeReferer = safeUrlPath(referer);
  const safeAgent = String(userAgent || '').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 500);
  const timestamp = normalizeTimestamp(accessedAt);
  if (!clientIp || !safePath) return false;

  const signature = [source, assetName, clientIp, method, safePath, status || '', safeAgent, timestamp].join('|');
  const eventHash = createHash('sha256').update(signature).digest('hex');
  const visitorKey = createHash('sha256').update(`${clientIp}|${safeAgent}`).digest('hex');
  const location = lookupGeoIp(clientIp);
  await db.prepare(`
    INSERT INTO access_events (
      event_hash, visitor_key, source, asset_name, client_ip, username, method,
      path, http_status, referer, user_agent, country, region, city,
      latitude, longitude, accessed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (event_hash) DO NOTHING
  `).run(
    eventHash, visitorKey, source, String(assetName || '').slice(0, 160), clientIp,
    username || null, String(method || 'GET').slice(0, 12), safePath,
    status !== null && status !== undefined && status !== '' && Number.isInteger(Number(status)) ? Number(status) : null,
    safeReferer, safeAgent,
    location.country || '', location.region || '', location.city || '',
    location.latitude, location.longitude, timestamp
  );

  await prune24hData(db);
  return true;
}

export async function prune24hData(db) {
  const now = Date.now();
  if (now - lastPruneAt <= 5 * 60 * 1000) return;
  lastPruneAt = now;
  const cutoff = new Date(now - 24 * 60 * 60 * 1000).toISOString();
  await db.prepare('DELETE FROM access_events WHERE accessed_at < ?').run(cutoff);
  await db.prepare('DELETE FROM website_checks WHERE checked_at < ?').run(cutoff);
  await db.prepare('DELETE FROM monitor_runs WHERE finished_at < ?').run(cutoff);
}

export async function recordNginxAccessLines(db, lines, { assetName = 'website' } = {}) {
  let recorded = 0;
  for (const line of lines) {
    const event = parseNginxAccessLine(line);
    if (!event) continue;
    if (await recordPageAccess(db, {
      source: 'nginx', assetName, ip: event.ip, method: event.method,
      path: event.path, status: event.status, referer: event.referer,
      userAgent: event.userAgent, accessedAt: event.timestamp,
    })) recorded += 1;
  }
  return recorded;
}

function safeUrlPath(value) {
  const raw = String(value || '').trim();
  if (!raw || raw === '-') return '';
  try {
    const parsed = new URL(raw, 'http://aegisweb.invalid');
    return `${parsed.pathname}`.slice(0, 500);
  } catch {
    return raw.split(/[?#]/, 1)[0].slice(0, 500);
  }
}

function normalizeTimestamp(value) {
  if (!value) return new Date().toISOString();
  if (/^\d{2}\/\w{3}\/\d{4}:/.test(value)) {
    const parsed = new Date(value.replace(/^([^/]+)\/([^/]+)\/([^:]+):/, '$1 $2 $3 '));
    if (!Number.isNaN(parsed.getTime())) return parsed.toISOString();
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();
}
