import net from 'node:net';
import { decryptSecret } from '../security/crypto.js';
import { sanitizeLogText } from '../security/validators.js';
import { upsertAlert } from '../services/threatAnalyzer.js';

function sendRespCommand(host, port, commands, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    let buffer = '';
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('Redis connection timeout'));
    }, timeoutMs);

    socket.on('connect', () => {
      const payload = commands
        .map((parts) => `*${parts.length}\r\n${parts.map((p) => `$${Buffer.byteLength(p)}\r\n${p}\r\n`).join('')}`)
        .join('');
      socket.write(payload);
    });

    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      // Wait briefly for pipelined responses
      setTimeout(() => {
        clearTimeout(timer);
        socket.end();
        resolve(buffer);
      }, 120);
    });

    socket.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

export async function inspectRedisTarget(target, config, db, { exposedPublicly = false } = {}) {
  const password = target.password_enc ? decryptSecret(target.password_enc, config.masterKey) : (config.redisDefaultPassword || '');
  try {
    // Probe unauthenticated PING first to detect missing requirepass!
    const unauthProbe = await sendRespCommand(target.host, Number(target.port || 6379), [['PING']]);
    const unauthenticatedAccess = unauthProbe.startsWith('+PONG');

    const cmds = [];
    if (password && !unauthenticatedAccess) {
      cmds.push(['AUTH', password]);
    }
    cmds.push(['INFO', 'server']);
    cmds.push(['INFO', 'memory']);
    cmds.push(['INFO', 'clients']);
    cmds.push(['DBSIZE']);
    cmds.push(['CLIENT', 'LIST']);

    const raw = await sendRespCommand(target.host, Number(target.port || 6379), cmds);
    if (raw.includes('-NOAUTH') || raw.includes('-WRONGPASS')) {
      throw new Error('Autentikasi Redis gagal (password salah atau belum diisi)');
    }

    const versionMatch = raw.match(/redis_version:([^\r\n]+)/);
    const memMatch = raw.match(/used_memory_human:([^\r\n]+)/);
    const clientsMatch = raw.match(/connected_clients:(\d+)/);
    const dbSizeMatch = raw.match(/:(\d+)/);

    const clientLines = raw
      .split(/\r?\n/)
      .filter((l) => l.includes('addr=') && l.includes('fd='))
      .slice(0, 30);

    const alerts = [];
    if (unauthenticatedAccess) {
      alerts.push({
        dedupeKey: `redis:${target.id}:no_auth`,
        source: 'redis',
        assetType: 'database',
        assetName: target.name,
        severity: exposedPublicly ? 'critical' : 'high',
        category: 'db_theft',
        title: `Redis "${target.name}" Tidak Memiliki Password (Unauthenticated)`,
        summary: `Redis merespons PING tanpa AUTH. Jika port 6379 terbuka, penyerang dapat mencuri cache/session atau menimpa SSH authorized_keys!`,
        technicalEvidence: { host: target.host, port: target.port, exposedPublicly },
        impactDescription: 'Redis tanpa autentikasi adalah target favorit bot ransomware dan pencurian token sesi pengguna.',
        manualSteps: [
          'Tambahkan `--requirepass <PASSWORD_KUAT>` pada `docker/infra/redis/docker-compose.yml`.',
          'Ubah port `6379:6379` menjadi `127.0.0.1:6379:6379` atau hapus port host jika hanya dipakai di `production_network`.',
          'Jalankan `sudo ufw deny 6379/tcp`.',
        ],
        autoActions: exposedPublicly
          ? [{ type: 'BLOCK_PORT_UFW', label: `Blokir Port ${target.port} di UFW`, target: String(target.port), risk: 'medium' }]
          : [],
      });
    }

    if (db) {
      for (const a of alerts) await upsertAlert(db, a);
      const score = unauthenticatedAccess ? (exposedPublicly ? 20 : 50) : 95;
      await db.prepare('UPDATE db_targets SET status = ?, security_score = ?, last_checked_at = ?, last_error = ? WHERE id = ?')
        .run('connected', score, new Date().toISOString(), '', target.id);
    }

    return {
      connected: true,
      unauthenticatedAccess,
      version: versionMatch ? versionMatch[1] : 'unknown',
      usedMemoryHuman: memMatch ? memMatch[1] : '-',
      connectedClients: clientsMatch ? Number(clientsMatch[1]) : 0,
      dbSize: dbSizeMatch ? Number(dbSizeMatch[1]) : 0,
      clients: clientLines.map((l) => sanitizeLogText(l, 200)),
    };
  } catch (err) {
    if (db) {
      await db.prepare('UPDATE db_targets SET status = ?, last_checked_at = ?, last_error = ? WHERE id = ?')
        .run('unreachable', new Date().toISOString(), sanitizeLogText(err.message, 400), target.id);
    }
    return {
      connected: false,
      error: sanitizeLogText(err.message, 400),
      clients: [],
    };
  }
}
