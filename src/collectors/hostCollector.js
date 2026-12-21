import fs from 'node:fs';
import os from 'node:os';
import { runNodeCommand } from '../services/sshExecutor.js';
import { upsertAlert } from '../services/threatAnalyzer.js';
import { isValidIp, isProtectedIp } from '../security/validators.js';
import { getTrustedIps } from '../security/ipTrust.js';

export async function collectHostMetrics(node, db) {
  const trustedIps = await getTrustedIps(db);
  const isLocal = !node || node.mode === 'local';
  const metrics = {
    hostname: isLocal ? os.hostname() : node.host,
    platform: isLocal ? `${os.type()} ${os.release()}` : 'Linux (SSH)',
    uptimeSec: isLocal ? Math.floor(os.uptime()) : null,
    cpuCount: isLocal ? os.cpus().length : null,
    loadAvg: isLocal ? os.loadavg().map((n) => Number(n.toFixed(2))) : [],
    memTotalMb: null,
    memUsedMb: null,
    memPercent: null,
    diskUsedPercent: null,
    diskAvailGb: null,
    ufwStatus: 'unknown',
    fail2banStatus: 'unknown',
    listeningPorts: [],
    sshFailedIps: [],
  };

  if (isLocal) {
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    metrics.memTotalMb = Math.round(totalMem / 1024 / 1024);
    metrics.memUsedMb = Math.round((totalMem - freeMem) / 1024 / 1024);
    metrics.memPercent = Math.round(((totalMem - freeMem) / totalMem) * 100);
  }

  // Disk usage
  const dfRes = await runNodeCommand(node, 'df', ['-B1', '/']);
  if (dfRes.ok && dfRes.stdout) {
    const lines = dfRes.stdout.trim().split(/\r?\n/);
    if (lines.length >= 2) {
      const cols = lines[1].trim().split(/\s+/);
      if (cols.length >= 5) {
        const avail = Number(cols[3]);
        const pct = parseInt(cols[4], 10);
        metrics.diskUsedPercent = Number.isFinite(pct) ? pct : null;
        metrics.diskAvailGb = Number.isFinite(avail) ? Number((avail / 1024 / 1024 / 1024).toFixed(1)) : null;
      }
    }
  }

  // Listening ports via ss
  const ssRes = await runNodeCommand(node, 'ss', ['-tuln']);
  if (ssRes.ok && ssRes.stdout) {
    const lines = ssRes.stdout.split(/\r?\n/).slice(1);
    for (const l of lines) {
      const cols = l.trim().split(/\s+/);
      if (cols.length >= 5) {
        metrics.listeningPorts.push({ proto: cols[0], state: cols[1], local: cols[4] });
      }
    }
  }

  // UFW firewall check
  const ufwRes = await runNodeCommand(node, 'ufw', ['status']);
  if (ufwRes.ok && ufwRes.stdout) {
    metrics.ufwStatus = /Status:\s+active/i.test(ufwRes.stdout) ? 'active' : 'inactive';
  } else {
    metrics.ufwStatus = 'unavailable';
  }

  // Fail2ban check
  const f2bRes = await runNodeCommand(node, 'fail2ban-client', ['status']);
  if (f2bRes.ok && f2bRes.stdout) {
    metrics.fail2banStatus = 'active';
  } else {
    metrics.fail2banStatus = 'unavailable';
  }

  // Check /var/log/auth.log for SSH brute force (if readable)
  if (isLocal && fs.existsSync('/var/log/auth.log')) {
    try {
      const raw = fs.readFileSync('/var/log/auth.log', 'utf8');
      const tailLines = raw.split(/\r?\n/).slice(-600);
      const ipCounts = new Map();
      for (const l of tailLines) {
        const m = l.match(/(?:Failed password|Invalid user).*?\bfrom\s+([0-9a-fA-F.:]+)/);
        if (m && isValidIp(m[1]) && !isProtectedIp(m[1], trustedIps)) {
          ipCounts.set(m[1], (ipCounts.get(m[1]) || 0) + 1);
        }
      }
      metrics.sshFailedIps = [...ipCounts.entries()]
        .map(([ip, count]) => ({ ip, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 15);
    } catch {
      // auth.log requires root/adm group
    }
  }

  if (db) {
    if (metrics.diskUsedPercent !== null && metrics.diskUsedPercent >= 88) {
      await upsertAlert(db, {
        dedupeKey: `host:${metrics.hostname}:disk_full`,
        source: 'host',
        assetType: 'server',
        assetName: metrics.hostname,
        severity: metrics.diskUsedPercent >= 95 ? 'critical' : 'high',
        category: 'host_resource',
        title: `Kapasitas Disk Server Hampir Penuh (${metrics.diskUsedPercent}%)`,
        summary: `Sisa ruang disk hanya ${metrics.diskAvailGb} GB. Disk penuh dapat menghentikan PostgreSQL dan menyebabkan korupsi data.`,
        technicalEvidence: { diskUsedPercent: metrics.diskUsedPercent, diskAvailGb: metrics.diskAvailGb },
        impactDescription: 'PostgreSQL, Docker, dan Nginx dapat crash mendadak jika disk mencapai 100%.',
        manualSteps: [
          'Cek folder terbesar: `du -h --max-depth=2 /srv /var/lib/docker`',
          'Bersihkan image Docker tidak terpakai: `docker image prune -a` dan log lama.',
        ],
        autoActions: [],
      });
    }

    if (metrics.ufwStatus === 'inactive') {
      await upsertAlert(db, {
        dedupeKey: `host:${metrics.hostname}:ufw_inactive`,
        source: 'host',
        assetType: 'server',
        assetName: metrics.hostname,
        severity: 'high',
        category: 'host_security',
        title: `Firewall UFW Tidak Aktif pada ${metrics.hostname}`,
        summary: 'Firewall host UFW dalam kondisi inactive, sehingga port container Docker yang ter-bind 0.0.0.0 dapat diakses publik.',
        technicalEvidence: { ufwStatus: metrics.ufwStatus },
        impactDescription: 'Tanpa firewall, port admin NPM (:81), Postgres (:5432), dan Redis (:6379) lebih mudah diserang.',
        manualSteps: [
          'Izinkan SSH, HTTP, HTTPS terlebih dahulu agar tidak terkunci: `sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp`',
          'Aktifkan UFW: `sudo ufw --force enable`',
        ],
        autoActions: [],
      });
    }

    for (const attacker of metrics.sshFailedIps) {
      if (attacker.count >= 8) {
        await upsertAlert(db, {
          dedupeKey: `host:ssh_bruteforce:${attacker.ip}`,
          source: 'host',
          assetType: 'server',
          assetName: metrics.hostname,
          severity: 'high',
          category: 'intrusion',
          title: `Serangan Brute Force SSH dari ${attacker.ip} (${attacker.count} gagal login)`,
          summary: `Terdeteksi ${attacker.count} percobaan gagal login SSH dari ${attacker.ip}.`,
          technicalEvidence: attacker,
          impactDescription: 'Penyerang mencoba menebak password SSH untuk mengambil alih server secara penuh.',
          manualSteps: [
            `Blokir IP via UFW: sudo ufw insert 1 deny from ${attacker.ip}`,
            'Nonaktifkan login password SSH (`PasswordAuthentication no` di `/etc/ssh/sshd_config`) dan wajibkan SSH Key.',
          ],
          autoActions: [{ type: 'BLOCK_IP_FIREWALL', label: `Blokir IP ${attacker.ip}`, target: attacker.ip, risk: 'medium' }],
        });
      }
    }
  }

  return metrics;
}
