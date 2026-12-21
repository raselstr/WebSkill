import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { analyzeNginxLines, upsertAlert } from '../services/threatAnalyzer.js';
import { sanitizeLogText } from '../security/validators.js';
import { getTrustedIps } from '../security/ipTrust.js';
import { runNodeCommand } from '../services/sshExecutor.js';
import { recordNginxAccessLines } from '../services/accessTracker.js';

function readTailLines(filePath, maxBytes = 256 * 1024, maxLines = 1500) {
  if (!fs.existsSync(filePath)) return [];
  const stat = fs.statSync(filePath);
  const start = Math.max(0, stat.size - maxBytes);
  const length = stat.size - start;
  if (length <= 0) return [];
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(length);
    fs.readSync(fd, buf, 0, length, start);
    const lines = buf.toString('utf8').split(/\r?\n/);
    return lines.slice(-maxLines);
  } finally {
    fs.closeSync(fd);
  }
}

export function parseNginxProxyConf(confContent, fileName = '') {
  const serverNamesMatch = confContent.match(/server_name\s+([^;]+);/);
  const forwardMatch = confContent.match(/set\s+\$server\s+"([^"]+)"\s*;[\s\S]*?set\s+\$port\s+(\d+)\s*;/i) ||
    confContent.match(/proxy_pass\s+https?:\/\/([^;\s]+);/i);
  const sslMatch = confContent.match(/ssl_certificate\s+([^;]+);/);
  const blockExploits = /block_exploits\.conf|aegis-security\.conf/i.test(confContent);

  const domains = serverNamesMatch
    ? serverNamesMatch[1].trim().split(/\s+/).filter((d) => d && d !== '_')
    : [];

  let forwardTarget = '';
  if (forwardMatch) {
    forwardTarget = forwardMatch[2] ? `${forwardMatch[1]}:${forwardMatch[2]}` : forwardMatch[1];
  }

  return {
    fileName,
    domains,
    forwardTarget,
    sslEnabled: Boolean(sslMatch),
    blockExploits,
    rawSnippet: sanitizeLogText(confContent, 4000),
  };
}

export async function collectNpmAndNginxState(node, db) {
  const trustedIps = await getTrustedIps(db);
  const npmDataDir = node?.npm_data_dir || '';
  const nginxLogDir = node?.nginx_log_dir || '';
  const proxyHosts = [];
  const logSources = [];
  const allAlerts = [];
  const recentLogs = [];

  if (!node || node.mode === 'local') {
    // 1. Read Nginx Proxy Manager SQLite database (read-only) if accessible
    if (npmDataDir) {
      const npmDbPath = path.join(npmDataDir, 'database.sqlite');
      if (fs.existsSync(npmDbPath)) {
        try {
          const npmDb = new DatabaseSync(npmDbPath, { readOnly: true });
          const rows = npmDb.prepare(`
            SELECT id, domain_names, forward_scheme, forward_host, forward_port,
                   certificate_id, ssl_forced, block_exploits, enabled, hsts_enabled,
                   http2_support, advanced_config
            FROM proxy_host WHERE is_deleted = 0
          `).all();
          for (const r of rows) {
            let domains = [];
            try {
              domains = JSON.parse(r.domain_names);
            } catch {
              domains = String(r.domain_names || '').split(',').map((s) => s.trim()).filter(Boolean);
            }
            const hostEntry = {
              id: r.id,
              source: 'npm_sqlite',
              domains,
              forwardTarget: `${r.forward_scheme}://${r.forward_host}:${r.forward_port}`,
              sslEnabled: Number(r.certificate_id) > 0,
              sslForced: Boolean(r.ssl_forced),
              blockExploits: Boolean(r.block_exploits),
              hstsEnabled: Boolean(r.hsts_enabled),
              enabled: Boolean(r.enabled),
            };
            proxyHosts.push(hostEntry);

            if (db && hostEntry.enabled && (!hostEntry.blockExploits || (hostEntry.sslEnabled && !hostEntry.hstsEnabled))) {
              const domainLabel = domains[0] || `NPM Proxy #${r.id}`;
              await upsertAlert(db, {
                dedupeKey: `npm:misconfig:${r.id}`,
                source: 'npm',
                assetType: 'npm_proxy',
                assetName: domainLabel,
                severity: 'medium',
                category: 'nginx_misconfig',
                title: `Konfigurasi keamanan NPM belum optimal pada ${domainLabel}`,
                summary: `Proxy Host ${domainLabel} belum mengaktifkan ${!hostEntry.blockExploits ? 'Block Common Exploits' : ''}${!hostEntry.hstsEnabled ? ' & HSTS' : ''}.`,
                technicalEvidence: hostEntry,
                impactDescription: 'Tanpa Block Common Exploits & HSTS, website lebih rentan terhadap pemindaian SQLi/XSS dasar dan downgrade HTTPS.',
                manualSteps: [
                  `Buka Nginx Proxy Manager -> Proxy Hosts -> Edit ${domainLabel}.`,
                  'Aktifkan "Block Common Exploits", "Force SSL", dan "HSTS Enabled".',
                  'Atau klik tombol Terapkan Hardening Nginx dari AegisWeb.',
                ],
                autoActions: [{ type: 'APPLY_NGINX_HARDENING', label: 'Terapkan Nginx Hardening Snippet', target: domainLabel, risk: 'low' }],
              });
            }
          }
          npmDb.close();
        } catch {
          // NPM DB may be locked or absent; fallback to .conf parsing
        }
      }

      // 2. Parse proxy_host/*.conf
      const confDir = path.join(npmDataDir, 'nginx', 'proxy_host');
      if (fs.existsSync(confDir)) {
        for (const f of fs.readdirSync(confDir).filter((x) => x.endsWith('.conf'))) {
          const content = fs.readFileSync(path.join(confDir, f), 'utf8');
          const parsed = parseNginxProxyConf(content, f);
          if (!proxyHosts.some((p) => p.domains.some((d) => parsed.domains.includes(d)))) {
            proxyHosts.push({ source: 'npm_conf', enabled: true, ...parsed });
          }
        }
      }

      // 3. Scan NPM log files
      const npmLogsDir = path.join(npmDataDir, 'logs');
      if (fs.existsSync(npmLogsDir)) {
        const files = fs.readdirSync(npmLogsDir).filter((f) => f.endsWith('.log')).slice(0, 25);
        for (const f of files) {
          const full = path.join(npmLogsDir, f);
          const lines = readTailLines(full);
          logSources.push({ file: full, lineCount: lines.length });
          const assetName = f.replace(/_(access|error)\.log$/, '');
          if (/access\.log$/.test(f)) await recordNginxAccessLines(db, lines, { assetName });
          const alerts = analyzeNginxLines(lines, { assetName, trustedIps });
          allAlerts.push(...alerts);
          recentLogs.push(...lines.slice(-15).map((l) => ({ file: f, line: sanitizeLogText(l, 320) })));
        }
      }
    }

    // 4. Scan host /var/log/nginx if present
    if (nginxLogDir && fs.existsSync(nginxLogDir)) {
      const files = fs.readdirSync(nginxLogDir).filter((f) => f.endsWith('.log')).slice(0, 15);
      for (const f of files) {
        const full = path.join(nginxLogDir, f);
        const lines = readTailLines(full);
        logSources.push({ file: full, lineCount: lines.length });
        if (/access\.log$/.test(f)) await recordNginxAccessLines(db, lines, { assetName: f.replace(/_access\.log$/, '') });
        const alerts = analyzeNginxLines(lines, { assetName: f, trustedIps });
        allAlerts.push(...alerts);
        recentLogs.push(...lines.slice(-15).map((l) => ({ file: f, line: sanitizeLogText(l, 320) })));
      }
    }
  } else {
    // Remote SSH log tail
    if (nginxLogDir) {
      const res = await runNodeCommand(node, 'tail', ['-n', '200', `${nginxLogDir}/access.log`, `${nginxLogDir}/error.log`]);
      if (res.ok && res.stdout) {
        const lines = res.stdout.split(/\r?\n/);
        logSources.push({ file: `${node.host}:${nginxLogDir}`, lineCount: lines.length });
        await recordNginxAccessLines(db, lines, { assetName: `${node.host}:nginx` });
        allAlerts.push(...analyzeNginxLines(lines, { assetName: `${node.host}:nginx`, trustedIps }));
        recentLogs.push(...lines.slice(-30).map((l) => ({ file: 'remote-nginx', line: sanitizeLogText(l, 320) })));
      }
    }
  }

  if (db) {
    const activeNginxKeys = new Set(allAlerts
      .filter((a) => a.source === 'nginx' && !a.isSimulation)
      .map((a) => a.dedupeKey));
    for (const a of allAlerts) {
      await upsertAlert(db, a);
      const classification = a.technicalEvidence?.classification;
      if (!a.isSimulation && ['blocked_or_missing_probe', 'scanner_activity'].includes(classification)) {
        await db.prepare(`
          UPDATE alerts SET status = 'resolved', resolved_at = ?, resolved_by = 'nginx_log_monitor'
          WHERE dedupe_key = ? AND status IN ('open', 'acknowledged', 'mitigated')
        `).run(new Date().toISOString(), a.dedupeKey);
      }
    }
    if (logSources.length > 0) {
      const currentAlerts = await db.prepare(`
        SELECT id, dedupe_key FROM alerts
        WHERE source = 'nginx' AND is_simulation = 0
          AND status IN ('open', 'acknowledged', 'mitigated')
      `).all();
      const resolvedAt = new Date().toISOString();
      for (const alert of currentAlerts) {
        if (activeNginxKeys.has(alert.dedupe_key)) continue;
        await db.prepare(`
          UPDATE alerts SET status = 'resolved', resolved_at = ?, resolved_by = 'nginx_log_window'
          WHERE id = ? AND status IN ('open', 'acknowledged', 'mitigated')
        `).run(resolvedAt, alert.id);
      }
    }
  }

  return {
    proxyHosts,
    logSources,
    detectedAlertCount: allAlerts.length,
    recentLogs: recentLogs.slice(-80),
  };
}

export function generateNginxSecuritySnippet(blockedIps = [], maintenanceDomain = '') {
  const denyLines = blockedIps.map((ip) => `deny ${ip};`).join('\n');
  const maintBlock = maintenanceDomain
    ? `\n# Maintenance mode aktif untuk ${maintenanceDomain}\n# return 503;\n`
    : '';
  return `# Managed by AegisWeb Control Center — Security & Anti-Exfiltration Snippet
# Pasang via include pada blok server {} atau NPM custom/server_custom.conf

${denyLines ? `# IP Diblokir Otomatis / Manual\n${denyLines}\n` : '# Belum ada IP diblokir\n'}${maintBlock}
# Blokir akses file rahasia, environment, git, sqlite & backup database
location ~* /(\\.(env|git|svn|htaccess|DS_Store)|docker-compose\\.ya?ml|package-lock\\.json|database\\.sqlite|.*\\.(sql|bak|backup|gz|tar))$ {
    deny all;
    return 404;
}

# Security Headers Pertahanan Browser
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), geolocation=(), microphone=()" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

# Sembunyikan versi Nginx
server_tokens off;
`;
}
