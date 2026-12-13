import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import { validateSafeHttpUrl, sanitizeLogText } from '../security/validators.js';
import { upsertAlert } from './threatAnalyzer.js';

const EXPECTED_SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
];

function probeTlsCertificate(hostname, port = 443) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port: Number(port), servername: hostname, rejectUnauthorized: false, timeout: 5000 },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          socket.end();
          if (!cert || !cert.valid_to) {
            return resolve(null);
          }
          const expiresAt = new Date(cert.valid_to);
          const daysLeft = Math.floor((expiresAt.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
          resolve({
            authorized,
            authorizationError: socket.authorizationError || '',
            issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown CA',
            subject: cert.subject?.CN || hostname,
            validTo: expiresAt.toISOString(),
            daysLeft,
          });
        } catch {
          socket.destroy();
          resolve(null);
        }
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve(null);
    });
    socket.on('error', () => resolve(null));
  });
}

function httpGetProbe(targetUrl) {
  return new Promise((resolve) => {
    const start = performance.now();
    const parsed = new URL(targetUrl);
    const mod = parsed.protocol === 'https:' ? https : http;
    const req = mod.request(
      targetUrl,
      { method: 'GET', timeout: 7000, rejectUnauthorized: false, headers: { 'User-Agent': 'AegisWeb-HealthMonitor/1.0' } },
      (res) => {
        res.resume();
        const latencyMs = Math.round(performance.now() - start);
        resolve({
          ok: res.statusCode >= 200 && res.statusCode < 500,
          statusCode: res.statusCode,
          latencyMs,
          headers: res.headers,
          error: '',
        });
      }
    );
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, statusCode: null, latencyMs: Math.round(performance.now() - start), headers: {}, error: 'Request timeout (>7s)' });
    });
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: null, latencyMs: Math.round(performance.now() - start), headers: {}, error: sanitizeLogText(err.message, 300) });
    });
    req.end();
  });
}

export function gradeSecurityHeaders(headers = {}, isHttps = false) {
  const present = [];
  const missing = [];
  for (const h of EXPECTED_SECURITY_HEADERS) {
    if (!isHttps && h === 'strict-transport-security') continue;
    if (headers[h]) present.push(h);
    else missing.push(h);
  }
  const serverBanner = headers['server'] || headers['x-powered-by'] || '';
  const totalChecked = isHttps ? EXPECTED_SECURITY_HEADERS.length : EXPECTED_SECURITY_HEADERS.length - 1;
  const score = Math.max(0, Math.round((present.length / Math.max(1, totalChecked)) * 100) - (serverBanner ? 10 : 0));
  return { score, present, missing, serverBanner };
}

export async function probeWebsite(site, db) {
  const checkUrl = validateSafeHttpUrl(site.url);
  if (!checkUrl.ok) {
    return { ok: false, error: checkUrl.reason };
  }

  const parsed = new URL(checkUrl.url);
  const isHttps = parsed.protocol === 'https:';
  const [httpResult, tlsInfo] = await Promise.all([
    httpGetProbe(checkUrl.url),
    isHttps ? probeTlsCertificate(parsed.hostname, parsed.port || 443) : Promise.resolve(null),
  ]);

  const headerGrade = httpResult.statusCode ? gradeSecurityHeaders(httpResult.headers, isHttps) : { score: 0, present: [], missing: [], serverBanner: '' };
  const isDown = !httpResult.ok || (httpResult.statusCode >= 500);
  const statusLabel = isDown ? 'down' : httpResult.statusCode >= 400 ? 'degraded' : 'healthy';
  const dnsFailure = /ENOTFOUND|EAI_AGAIN/i.test(httpResult.error || '');
  const recoveryEligible = Boolean(site.container_name) && !dnsFailure && !/^(?:aegisweb(?:-local)?|npm|nginx-proxy-manager|postgres|redis|.*-(?:db|database|postgres|redis))$/i.test(site.container_name);
  const now = new Date().toISOString();

  if (db) {
    await db.prepare(`
      UPDATE websites SET
        last_status = ?,
        last_http_code = ?,
        last_latency_ms = ?,
        ssl_expires_at = ?,
        ssl_issuer = ?,
        security_headers_score = ?,
        headers_detail_json = ?,
        last_error = ?,
        last_checked_at = ?
      WHERE id = ?
    `).run(
      statusLabel,
      httpResult.statusCode,
      httpResult.latencyMs,
      tlsInfo?.validTo || null,
      tlsInfo?.issuer || '',
      headerGrade.score,
      JSON.stringify(headerGrade),
      httpResult.error || (httpResult.statusCode >= 500 ? `HTTP ${httpResult.statusCode}` : ''),
      now,
      site.id
    );

    await db.prepare(`
      INSERT INTO website_checks (website_id, checked_at, ok, http_code, latency_ms, tls_days_left, error_message)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(site.id, now, isDown ? 0 : 1, httpResult.statusCode, httpResult.latencyMs, tlsInfo?.daysLeft ?? null, httpResult.error || '');

    const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    await db.prepare('DELETE FROM website_checks WHERE website_id = ? AND checked_at < ?').run(site.id, cutoff);

    if (isDown) {
      await upsertAlert(db, {
        dedupeKey: `http:down:${site.id}`,
        source: 'http',
        assetType: 'website',
        assetName: site.name,
        severity: 'critical',
        category: site.container_name ? 'container_failure' : 'web_error',
        title: `Website ${site.name} Tidak Dapat Diakses (${httpResult.statusCode || httpResult.error})`,
        summary: `Probe ke ${site.url} gagal dengan status ${httpResult.statusCode || 'Koneksi Gagal'}: ${httpResult.error || 'Server Error'}.`,
        technicalEvidence: {
          url: site.url,
          statusCode: httpResult.statusCode,
          latencyMs: httpResult.latencyMs,
          error: httpResult.error,
          containerName: site.container_name || null,
        },
        impactDescription: 'Website tidak dapat diakses oleh pengguna (downtime / 502 / 500 / timeout).',
        manualSteps: [
          dnsFailure
            ? `Probe gagal menyelesaikan nama domain (${httpResult.error}). Perbaiki record DNS domain; restart aplikasi tidak akan memperbaikinya.`
            : recoveryEligible
              ? `Gunakan tindakan “Pulihkan & Cek Ulang” untuk me-restart container ${site.container_name}, lalu uji URL ini kembali.`
              : site.container_name
                ? `Container ${site.container_name} termasuk layanan inti/database dan tidak dapat di-restart lewat pemulihan per website.`
                : 'Website ini belum terhubung ke nama container, jadi restart otomatis belum aman. Hubungkan nama container aplikasi yang benar pada data website terlebih dahulu.',
          'Untuk HTTP 502/503, periksa hostname dan port upstream di Nginx Proxy Manager serta jaringan Docker.',
          'Untuk timeout atau koneksi ditolak, periksa status container dan database/Redis yang dibutuhkan aplikasi.',
          'Untuk kegagalan DNS atau SSL, periksa DNS domain dan sertifikat Nginx Proxy Manager; restart aplikasi tidak akan memperbaikinya.',
        ],
        autoActions: recoveryEligible
          ? [{ type: 'RECOVER_WEBSITE', label: `Pulihkan & Cek Ulang ${site.name}`, target: String(site.id), risk: 'medium' }]
          : [],
      });
    } else {
      await db.prepare(`
        UPDATE alerts
        SET status = 'resolved', resolved_at = ?, resolved_by = 'health_monitor'
        WHERE dedupe_key = ? AND status IN ('open', 'acknowledged', 'mitigated')
      `).run(now, `http:down:${site.id}`);
    }

    if (tlsInfo && tlsInfo.daysLeft <= 14) {
      await upsertAlert(db, {
        dedupeKey: `http:ssl:${site.id}`,
        source: 'http',
        assetType: 'website',
        assetName: site.name,
        severity: tlsInfo.daysLeft <= 3 ? 'critical' : 'high',
        category: 'ssl_expiry',
        title: tlsInfo.daysLeft <= 0
          ? `Sertifikat SSL ${site.name} SUDAH KEDALUWARSA`
          : `Sertifikat SSL ${site.name} Akan Kedaluwarsa (${tlsInfo.daysLeft} hari lagi)`,
        summary: `Sertifikat TLS dari ${tlsInfo.issuer} berakhir pada ${tlsInfo.validTo}.`,
        technicalEvidence: tlsInfo,
        impactDescription: 'Browser akan menampilkan peringatan "Your connection is not private" dan memblokir pengguna.',
        manualSteps: [
          'Buka Nginx Proxy Manager -> SSL Certificates -> klik Renew Now.',
          'Pastikan port 80 terbuka untuk HTTP-01 challenge Let\'s Encrypt dan DNS domain mengarah ke server.',
        ],
        autoActions: [],
      });
    }
  }

  return {
    ok: !isDown,
    statusLabel,
    httpCode: httpResult.statusCode,
    latencyMs: httpResult.latencyMs,
    tlsInfo,
    headerGrade,
    error: httpResult.error,
  };
}
