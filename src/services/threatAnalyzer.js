import { isValidIp, isProtectedIp, sanitizeLogText } from '../security/validators.js';

const WEB_ATTACK_SIGNATURES = [
  {
    id: 'sqli',
    category: 'intrusion',
    severity: 'critical',
    label: 'Percobaan SQL Injection (SQLi)',
    regex: /(\bunion\b[\s+%]+(\ball\b[\s+%]+)?\bselect\b|(\bor\b|\band\b)\s+1\s*=\s*1|pg_sleep\s*\(|sleep\s*\(|benchmark\s*\(|information_schema|xp_cmdshell|'\s*--\s|;\s*drop\s+table)/i,
    impact: 'Penyerang berusaha mengekstrak data database, melewati autentikasi, atau mengeksekusi perintah SQL berbahaya melalui parameter HTTP.',
    manualSteps: [
      'Periksa endpoint dan parameter query yang diserang pada log Nginx/aplikasi.',
      'Pastikan seluruh query backend menggunakan parameterized queries / ORM binding (bukan konkatenasi string).',
      'Blokir IP penyerang di firewall UFW (`sudo ufw insert 1 deny from <IP>`) dan Nginx (`deny <IP>;`).',
      'Aktifkan rate limiting Nginx pada endpoint sensitif (`/login`, `/api/`).',
    ],
  },
  {
    id: 'path_traversal',
    category: 'intrusion',
    severity: 'high',
    label: 'Percobaan Path Traversal / Local File Inclusion (LFI)',
    regex: /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/|\/etc\/passwd|\/etc\/shadow|\/proc\/self\/environ|php:\/\/input|php:\/\/filter)/i,
    impact: 'Penyerang mencoba membaca file sensitif server seperti /etc/passwd, file konfigurasi, atau kredensial aplikasi.',
    manualSteps: [
      'Audit handler file/download di aplikasi untuk memastikan path dinormalisasi dengan `path.resolve` dan dibatasi ke direktori root aman.',
      'Tambahkan aturan Nginx untuk memblokir `..` dan akses file sistem.',
      'Blokir IP sumber serangan apabila terjadi berulang.',
    ],
  },
  {
    id: 'secret_probe',
    category: 'intrusion',
    severity: 'high',
    label: 'Pemindaian File Rahasia (.env / .git / Backup / Admin)',
    regex: /(\/\.env\b|\/\.git\/|\/\.aws\/|\/docker-compose\.ya?ml|\/database\.sqlite|\/backup\.(sql|gz|zip)|\/phpinfo\.php|\/wp-login\.php|\/actuator\/env|\/config\.json)/i,
    impact: 'Bot scanner mencoba mencuri file `.env` (kredensial DB/API), riwayat `.git`, atau dump SQL yang tidak sengaja terekspos publik.',
    manualSteps: [
      'Pastikan file `.env`, `.git`, `.sqlite`, `.sql`, dan `.backup.gz` TIDAK berada di folder public webroot.',
      'Tambahkan blokir eksplisit di Nginx: `location ~ /\\.(env|git|ht|svn) { deny all; return 404; }`.',
      'Jika `.env` sempat mengembalikan status HTTP 200, SEGERA rotasi semua password DB, API key, dan SECRET_KEY!',
    ],
  },
  {
    id: 'xss_probe',
    category: 'intrusion',
    severity: 'high',
    label: 'Percobaan Cross-Site Scripting (XSS)',
    regex: /(<script\b|%3cscript|javascript:|onerror\s*=|onload\s*=|document\.cookie)/i,
    impact: 'Upaya menyisipkan skrip berbahaya ke halaman web untuk mencuri cookie sesi pengguna atau mengambil alih akun admin.',
    manualSteps: [
      'Terapkan Content-Security-Policy (CSP) ketat dengan nonce dan tanpa unsafe-inline.',
      'Pastikan cookie sesi memakai flag `HttpOnly`, `SameSite=Lax`, dan `Secure`.',
      'Gunakan `textContent` / escaping HTML di seluruh template.',
    ],
  },
  {
    id: 'cmd_injection',
    category: 'intrusion',
    severity: 'critical',
    label: 'Percobaan Remote Command Injection / Webshell',
    regex: /(;\s*(cat|id|whoami|uname|curl|wget|bash|sh)\b|\$\((whoami|id|cat)|\/shell\.php|c99\.php|eval\s*\(\s*base64_decode)/i,
    impact: 'Serangan kritikal untuk mengeksekusi perintah shell di dalam container atau server.',
    manualSteps: [
      'Periksa proses berjalan di dalam container (`docker top <container>`) untuk memastikan tidak ada webshell aktif.',
      'Pastikan aplikasi tidak pernah memakai `exec`/`shell=True` dengan input user.',
      'Blokir IP penyerang segera dan audit integritas file container.',
    ],
  },
  {
    id: 'scanner_ua',
    category: 'intrusion',
    severity: 'medium',
    label: 'Aktivitas Vulnerability Scanner / Bot Otomatis',
    regex: /\b(sqlmap|nikto|nuclei|gobuster|dirbuster|ffuf|wfuzz|masscan|zgrab|wpscan|acunetix)\b/i,
    impact: 'Alat pemindai otomatis mencari celah keamanan dan titik lemah endpoint website Anda.',
    manualSteps: [
      'Blokir IP pemindai dan pertimbangkan rate-limiting / fail2ban Nginx.',
      'Verifikasi tidak ada endpoint admin atau debug yang terbuka ke publik.',
    ],
  },
];

// Combined Nginx log line parser (supports standard Nginx and NPM proxy logs)
const NGINX_LOG_RE = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+[^"]*"\s+(\d{3})\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"/;
const BUSINESS_INPUT_PATH_RE = /(?:^|\/)(?:laporan|lapor|reports?|aduan|pengaduan|submissions?|form)(?:\/|$)/i;
const STRONG_ATTACK_SIGNATURES = {
  sqli: /(\bunion\b\s+(\ball\b\s+)?\bselect\b|(?:\bor\b|\band\b)\s+['"]?1['"]?\s*=\s*['"]?1|(?:pg_)?sleep\s*\(|benchmark\s*\(|information_schema|xp_cmdshell|;\s*drop\s+table)/i,
  path_traversal: /(\/etc\/(passwd|shadow)|\/proc\/self\/environ|php:\/\/(input|filter)|(?:^|\/)\.\.(?:\/|\\))/i,
  secret_probe: /(\/\.env\b|\/\.git\/|\/\.aws\/|\/docker-compose\.ya?ml|\/database\.sqlite|\/backup\.(sql|gz|zip)|\/phpinfo\.php|\/wp-login\.php|\/actuator\/env|\/config\.json)/i,
  xss_probe: /(<script\b|javascript:|onerror\s*=|onload\s*=|document\.cookie)/i,
  cmd_injection: /(\$\(|;\s*(cat|id|whoami|uname|curl|wget|bash|sh)\b|\/shell\.php|c99\.php|eval\s*\(\s*base64_decode)/i,
};

function requestParts(target) {
  const raw = String(target || '/');
  const queryAt = raw.indexOf('?');
  return {
    pathname: queryAt < 0 ? raw : raw.slice(0, queryAt),
    query: queryAt < 0 ? '' : raw.slice(queryAt + 1),
  };
}

function isSuccessfulBusinessInput(parsed) {
  const method = String(parsed.method || '').toUpperCase();
  const { pathname } = requestParts(parsed.path);
  return ['POST', 'PUT', 'PATCH'].includes(method) &&
    parsed.status >= 200 && parsed.status < 300 &&
    BUSINESS_INPUT_PATH_RE.test(pathname);
}

function classifyAttack(sigId, count, strongHits, statuses) {
  if (sigId === 'scanner_ua') return { classification: 'scanner_activity', confidence: 'low' };
  if (sigId === 'secret_probe' && statuses.includes(200)) {
    return { classification: 'possible_exposure', confidence: 'high' };
  }
  if (statuses.length > 0 && statuses.every((status) => status < 200 || status >= 300)) {
    return { classification: 'blocked_or_missing_probe', confidence: strongHits > 0 ? 'high' : 'medium' };
  }
  if (strongHits > 0 || count >= 3) return { classification: 'exploit_attempt', confidence: 'high' };
  return { classification: 'suspicious_request', confidence: 'medium' };
}

export function parseNginxAccessLine(line) {
  const m = NGINX_LOG_RE.exec(line);
  if (m) {
    return {
      ip: m[1],
      timestamp: m[2],
      method: m[3],
      path: m[4],
      status: Number(m[5]),
      bytes: Number(m[6]),
      referer: m[7],
      userAgent: m[8],
      raw: line,
    };
  }
  // NPM format often starts with [timestamp] - status ... or includes client IP
  const npmMatch = line.match(/\[([^\]]+)\]\s+(?:-\s+)?(\d{3})\s+(\d{3})?\s*-\s*([A-Z]+)\s+https?\s+(\S+)\s+"([^"]+)"\s+\[Client\s+([^\]]+)\](?:\s+\[Length\s+(\d+)\])?.*?"([^"]*)"\s+"[^"]*"\s*$/i);
  if (npmMatch) {
    let targetUrl;
    try {
      targetUrl = new URL(`http://${npmMatch[5]}${npmMatch[6]}`);
    } catch {
      targetUrl = null;
    }
    return {
      ip: npmMatch[7].trim(),
      timestamp: npmMatch[1],
      method: npmMatch[4],
      path: targetUrl ? `${targetUrl.pathname}${targetUrl.search}` : npmMatch[6],
      host: targetUrl?.host || npmMatch[5],
      status: Number(npmMatch[2]),
      bytes: Number(npmMatch[8] || 0),
      referer: '-',
      userAgent: npmMatch[9] || '',
      raw: line,
    };
  }
  return null;
}

function normalizeInspectionText(raw) {
  let decoded = String(raw || '');
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(decoded.replace(/\+/g, ' '));
      if (next === decoded) break;
      decoded = next;
    } catch {
      decoded = decoded.replace(/%20/gi, ' ').replace(/%27/gi, "'").replace(/%22/gi, '"').replace(/%2f/gi, '/').replace(/%3c/gi, '<').replace(/%3e/gi, '>');
      break;
    }
  }
  return `${raw} ${decoded}`;
}

export function analyzeNginxLines(lines, { assetName = 'nginx', isSimulation = false, trustedIps = [] } = {}) {
  const ipBuckets = new Map();
  const errorCounts = { http5xx: 0, http4xx: 0, badGateway: 0, samples5xx: [] };
  const attackFindings = new Map();
  const homepageResponseSizes = new Set();

  for (const rawLine of lines) {
    const parsed = parseNginxAccessLine(rawLine);
    if (!parsed || parsed.status !== 200 || parsed.bytes <= 0) continue;
    if (requestParts(parsed.path).pathname === '/') homepageResponseSizes.add(parsed.bytes);
  }

  for (const rawLine of lines) {
    if (!rawLine || !rawLine.trim()) continue;

    // Check nginx error.log patterns
    if (/\[(error|emerg|alert|crit)\]/i.test(rawLine) && /upstream|connect\(\) failed|timed out|SSL_do_handshake|no live upstreams/i.test(rawLine)) {
      errorCounts.badGateway += 1;
      if (errorCounts.samples5xx.length < 5) {
        errorCounts.samples5xx.push(sanitizeLogText(rawLine, 300));
      }
      continue;
    }

    const parsed = parseNginxAccessLine(rawLine);
    if (!parsed) continue;

    const ip = parsed.ip;
    if (parsed.status >= 500) {
      errorCounts.http5xx += 1;
      if (errorCounts.samples5xx.length < 5) {
        errorCounts.samples5xx.push(sanitizeLogText(`${parsed.ip} ${parsed.method} ${parsed.path} -> ${parsed.status}`, 300));
      }
    } else if (parsed.status >= 400) {
      errorCounts.http4xx += 1;
    }

    if (isValidIp(ip) && !isProtectedIp(ip, trustedIps)) {
      const stats = ipBuckets.get(ip) || { total: 0, errors4xx: 0, successfulResponses: 0, login401: 0, loginSuccess: 0, paths: new Set() };
      stats.total += 1;
      if (parsed.status >= 400 && parsed.status < 500) stats.errors4xx += 1;
      else if (parsed.status >= 200 && parsed.status < 400) stats.successfulResponses += 1;
      if (/login|auth|admin|token|signin/i.test(parsed.path)) {
        if (parsed.status === 401 || parsed.status === 403) stats.login401 += 1;
        else if (String(parsed.method || '').toUpperCase() === 'POST' && parsed.status >= 200 && parsed.status < 300) stats.loginSuccess += 1;
      }
      if (stats.paths.size < 10) stats.paths.add(parsed.path);
      ipBuckets.set(ip, stats);
    }

    const { pathname, query } = requestParts(parsed.path);
    const isBusinessInput = isSuccessfulBusinessInput(parsed);
    const pathAndAgentText = normalizeInspectionText(`${pathname} ${parsed.userAgent}`);
    const queryText = normalizeInspectionText(query);
    const inspectText = normalizeInspectionText(`${parsed.path} ${parsed.userAgent}`);
    for (const sig of WEB_ATTACK_SIGNATURES) {
      const signatureText = sig.id === 'secret_probe' ? normalizeInspectionText(pathname) : inspectText;
      // Request bodies are not present in Nginx access logs. A successful form
      // submission may legitimately mention exploit terms in its query text.
      // Do not treat that business input as an attack unless the path or agent
      // itself carries the signature.
      if (isBusinessInput && ['sqli', 'xss'].includes(sig.id) &&
          sig.regex.test(queryText) && !sig.regex.test(pathAndAgentText)) {
        continue;
      }
      if (!isProtectedIp(ip, trustedIps) && sig.regex.test(signatureText)) {
        const strongPattern = STRONG_ATTACK_SIGNATURES[sig.id];
        const strongHit = Boolean(strongPattern?.test(signatureText));
        const likelyFallback = sig.id === 'secret_probe' && parsed.status === 200 && parsed.bytes > 0 &&
          [...homepageResponseSizes].some((size) => Math.abs(size - parsed.bytes) <= Math.max(16, Math.floor(size * 0.002)));
        const key = `${sig.id}:${ip}:${assetName}`;
        const existing = attackFindings.get(key);
        if (existing) {
          existing.count += 1;
          existing.statuses.add(parsed.status);
          if (strongHit) existing.strongHits += 1;
          if (existing.samples.length < 4) existing.samples.push(sanitizeLogText(`${parsed.method} ${parsed.path} [${parsed.status}]${parsed.bytes ? ` [${parsed.bytes} bytes]` : ''}`, 240));
          // Escalate if secret probe got HTTP 200!
          if (sig.id === 'secret_probe' && parsed.status === 200) {
            existing.likelyFallback ||= likelyFallback;
            if (!likelyFallback) {
              existing.severity = 'high';
              existing.exposed200 = true;
            }
          }
        } else {
          attackFindings.set(key, {
            sig,
            ip,
            assetName,
            count: 1,
            strongHits: strongHit ? 1 : 0,
            statuses: new Set([parsed.status]),
            exposed200: sig.id === 'secret_probe' && parsed.status === 200 && !likelyFallback,
            likelyFallback,
            severity: sig.id === 'secret_probe' && parsed.status === 200 && !likelyFallback ? 'high' : sig.severity,
            samples: [sanitizeLogText(`${parsed.method} ${parsed.path} [${parsed.status}]${parsed.bytes ? ` [${parsed.bytes} bytes]` : ''}`, 240)],
          });
        }
      }
    }
  }

  const alerts = [];

  for (const [key, item] of attackFindings.entries()) {
    const canBlockIp = isValidIp(item.ip) && !isProtectedIp(item.ip);
    const manualSteps = [...item.sig.manualSteps];
    const classified = item.likelyFallback && !item.exposed200
      ? { classification: 'blocked_or_missing_probe', confidence: 'medium' }
      : classifyAttack(item.sig.id, item.count, item.strongHits, [...item.statuses]);
    const offerWebBlock = canBlockIp && classified.confidence === 'high' && item.sig.id !== 'scanner_ua';
    if (canBlockIp) {
      manualSteps.push('Gunakan aksi blokir web di bawah hanya jika alamat sumber bukan milik pengguna, kantor, VPN, atau pemantau resmi.');
    }
    const autoActions = [];
    if (offerWebBlock) {
      autoActions.push({ type: 'BLOCK_IP_NPM', label: `Blokir IP ${item.ip} pada situs`, target: item.ip, risk: 'high' });
    }
    if (classified.confidence === 'high' && item.sig.id === 'secret_probe') {
      autoActions.push({ type: 'APPLY_NGINX_HARDENING', label: 'Tutup akses file sensitif pada semua situs NPM', target: 'npm', risk: 'medium' });
    }
    alerts.push({
      dedupeKey: `${isSimulation ? 'sim:' : ''}nginx:${key}`,
      source: isSimulation ? 'drill' : 'nginx',
      assetType: 'website',
      assetName: item.assetName,
      severity: item.likelyFallback && !item.exposed200 ? 'medium' : item.severity,
      category: item.sig.category,
      title: item.exposed200
        ? `Potensi file sensitif terakses (HTTP 200) dari ${item.ip}`
        : `${item.sig.label} dari ${item.ip} (${item.count}x)`,
      summary: item.exposed200
        ? `Permintaan ke file sensitif mendapat HTTP 200 pada ${item.assetName}. Ini perlu diverifikasi; respons 200 saja belum membuktikan isi file berhasil dibaca.`
        : item.likelyFallback
          ? `Probe file sensitif menerima respons yang ukurannya hampir sama dengan halaman utama ${item.assetName}; ini kemungkinan fallback halaman aplikasi, bukan berkas rahasia.`
        : `Terdeteksi ${item.count} permintaan mencurigakan pola ${item.sig.id} dari IP ${item.ip} ke ${item.assetName}.`,
      technicalEvidence: {
        attackerIp: item.ip,
        signature: item.sig.id,
        hitCount: item.count,
        exposed200: item.exposed200,
        likelyFallback: item.likelyFallback,
        classification: classified.classification,
        confidence: classified.confidence,
        httpStatuses: [...item.statuses],
        samples: item.samples,
      },
      impactDescription: item.sig.impact,
      manualSteps,
      autoActions,
      isSimulation,
    });
  }

  // Brute force & scanner spike detection per IP
  for (const [ip, stats] of ipBuckets.entries()) {
    if (stats.login401 >= 6) {
      alerts.push({
        dedupeKey: `${isSimulation ? 'sim:' : ''}nginx:bruteforce:${ip}:${assetName}`,
        source: isSimulation ? 'drill' : 'nginx',
        assetType: 'website',
        assetName,
        severity: 'high',
        category: 'intrusion',
        title: `Brute Force Login / Auth dari ${ip} (${stats.login401} gagal)`,
        summary: `IP ${ip} melakukan ${stats.login401} percobaan login/auth ditolak (401/403) pada ${assetName}.`,
        technicalEvidence: {
          attackerIp: ip,
          failedAuthCount: stats.login401,
          successfulAuthResponses: stats.loginSuccess,
          totalHits: stats.total,
          classification: stats.loginSuccess === 0 ? 'blocked_or_missing_probe' : 'suspicious_request',
          confidence: 'high',
          paths: [...stats.paths],
        },
        impactDescription: 'Serangan brute force atau credential stuffing berisiko mengambil alih akun admin/user jika tidak dibatasi.',
        manualSteps: [
          `Blokir IP penyerang: sudo ufw insert 1 deny from ${ip}`,
          'Aktifkan rate limiting login (`limit_req_zone`) di Nginx serta autentikasi 2FA TOTP.',
        ],
        autoActions: [{ type: 'BLOCK_IP_FIREWALL', label: `Blokir IP ${ip}`, target: ip, risk: 'medium' }],
        isSimulation,
      });
    } else if (stats.errors4xx >= 30) {
      const mostlyRejected = stats.total > 0 && (stats.errors4xx / stats.total) >= 0.2;
      alerts.push({
        dedupeKey: `${isSimulation ? 'sim:' : ''}nginx:flood:${ip}:${assetName}`,
        source: isSimulation ? 'drill' : 'nginx',
        assetType: 'website',
        assetName,
        severity: 'medium',
        category: 'intrusion',
        title: `Lonjakan Traffic / Fuzzing 4xx dari ${ip}`,
        summary: `IP ${ip} menghasilkan ${stats.total} request (${stats.errors4xx} error 4xx) dalam jendela log terbaru.`,
        technicalEvidence: {
          attackerIp: ip,
          totalHits: stats.total,
          errors4xx: stats.errors4xx,
          successfulResponses: stats.successfulResponses,
          classification: mostlyRejected ? 'blocked_or_missing_probe' : 'suspicious_request',
          confidence: mostlyRejected ? 'high' : 'medium',
          paths: [...stats.paths],
        },
        impactDescription: 'Potensi directory brute-forcing atau DoS ringan yang membebani backend aplikasi.',
        manualSteps: [
          `Evaluasi apakah IP ${ip} adalah bot berbahaya; blokir via UFW atau Fail2Ban jika bukan traffic sah.`,
          'Tambahkan Nginx `limit_req` untuk membatasi burst request per IP.',
        ],
        autoActions: [{ type: 'BLOCK_IP_FIREWALL', label: `Blokir IP ${ip}`, target: ip, risk: 'medium' }],
        isSimulation,
      });
    }
  }

  // HTTP 5xx & Bad Gateway error detection
  if (assetName !== 'fallback_http' && (errorCounts.http5xx >= 3 || errorCounts.badGateway >= 5)) {
    alerts.push({
      dedupeKey: `${isSimulation ? 'sim:' : ''}nginx:5xx:${assetName}`,
      source: isSimulation ? 'drill' : 'nginx',
      assetType: 'nginx',
      assetName,
      severity: errorCounts.badGateway >= 5 || errorCounts.http5xx >= 10 ? 'critical' : 'high',
      category: 'web_error',
      title: `Lonjakan Error HTTP 5xx / Bad Gateway pada ${assetName}`,
      summary: `Terdeteksi ${errorCounts.http5xx} respons 5xx dan ${errorCounts.badGateway} error upstream Nginx pada ${assetName}.`,
      technicalEvidence: {
        http5xx: errorCounts.http5xx,
        upstreamErrors: errorCounts.badGateway,
        samples: errorCounts.samples5xx,
      },
      impactDescription: 'Pengguna gagal mengakses website (502 Bad Gateway / 504 Timeout / 500 Server Error) akibat backend container mati atau overload.',
      manualSteps: [
        'Cek status container backend terkait (`docker ps -a` dan `docker logs --tail 100 <container>`).',
        'Pastikan container aplikasi tergabung dalam Docker network yang sama dengan Nginx/NPM (`production_network`).',
        'Periksa penggunaan RAM/CPU dan koneksi database backend.',
      ],
      autoActions: [{ type: 'APPLY_NGINX_HARDENING', label: 'Validasi & Reload Konfigurasi Nginx', target: assetName, risk: 'low' }],
      isSimulation,
    });
  }

  return alerts;
}

export async function upsertAlert(db, alert) {
  const now = new Date().toISOString();
  const res = await db.prepare(`
    INSERT INTO alerts (
      dedupe_key, source, asset_type, asset_name, severity, category,
      title, summary, technical_evidence_json, impact_description,
      manual_steps_json, auto_actions_json, status, is_simulation,
      occurrence_count, first_seen_at, last_seen_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, 1, ?, ?)
    ON CONFLICT (dedupe_key) DO UPDATE SET
      severity = EXCLUDED.severity,
      title = EXCLUDED.title,
      summary = EXCLUDED.summary,
      technical_evidence_json = EXCLUDED.technical_evidence_json,
      impact_description = EXCLUDED.impact_description,
      manual_steps_json = EXCLUDED.manual_steps_json,
      auto_actions_json = EXCLUDED.auto_actions_json,
      status = CASE WHEN alerts.status IN ('resolved', 'mitigated') THEN 'open' ELSE alerts.status END,
      resolved_at = CASE WHEN alerts.status IN ('resolved', 'mitigated') THEN NULL ELSE alerts.resolved_at END,
      resolved_by = CASE WHEN alerts.status IN ('resolved', 'mitigated') THEN NULL ELSE alerts.resolved_by END,
      occurrence_count = alerts.occurrence_count + 1,
      last_seen_at = EXCLUDED.last_seen_at
    RETURNING id, (xmax = 0) AS is_new
  `).run(
    alert.dedupeKey,
    alert.source,
    alert.assetType,
    alert.assetName,
    alert.severity,
    alert.category,
    alert.title,
    alert.summary,
    JSON.stringify(alert.technicalEvidence || {}),
    alert.impactDescription || '',
    JSON.stringify(alert.manualSteps || []),
    JSON.stringify(alert.autoActions || []),
    alert.isSimulation ? 1 : 0,
    now,
    now
  );
  return { id: Number(res.lastInsertRowid || res.rows?.[0]?.id), isNew: Boolean(res.is_new ?? res.isNew ?? res.rows?.[0]?.is_new) };
}
