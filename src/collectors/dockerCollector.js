import fs from 'node:fs';
import http from 'node:http';
import { maskEnvEntries, validateContainerName, sanitizeLogText } from '../security/validators.js';
import { runNodeCommand } from '../services/sshExecutor.js';
import { upsertAlert } from '../services/threatAnalyzer.js';
import { encryptSecret } from '../security/crypto.js';

function dockerSocketRequest(socketPath, method, apiPath, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath, path: apiPath, method }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode >= 400) {
          return reject(new Error(`Docker API ${res.statusCode}: ${raw.slice(0, 200)}`));
        }
        try {
          resolve(raw ? JSON.parse(raw) : null);
        } catch {
          resolve(raw);
        }
      });
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error('Docker socket timeout'));
    });
    req.on('error', reject);
    req.end();
  });
}

function dockerSocketRaw(socketPath, apiPath, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath, path: apiPath, method: 'GET' }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve(stripDockerStreamHeaders(Buffer.concat(chunks)));
      });
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error('Docker socket timeout')));
    req.on('error', reject);
    req.end();
  });
}

function stripDockerStreamHeaders(buf) {
  // Docker multiplexed log frames have 8-byte header when tty=false
  if (buf.length < 8) return buf.toString('utf8');
  const firstType = buf[0];
  if ((firstType === 1 || firstType === 2) && buf[1] === 0 && buf[2] === 0 && buf[3] === 0) {
    let offset = 0;
    const parts = [];
    while (offset + 8 <= buf.length) {
      const size = buf.readUInt32BE(offset + 4);
      offset += 8;
      if (offset + size > buf.length) {
        parts.push(buf.subarray(offset).toString('utf8'));
        break;
      }
      parts.push(buf.subarray(offset, offset + size).toString('utf8'));
      offset += size;
    }
    return parts.join('');
  }
  return buf.toString('utf8');
}

const SENSITIVE_DB_PORTS = new Set([5432, 6379, 3306, 27017, 9200]);

export function auditContainerPosture(inspectInfo) {
  const findings = [];
  const name = (inspectInfo.Name || '').replace(/^\//, '');
  const state = inspectInfo.State || {};
  const hostCfg = inspectInfo.HostConfig || {};
  const config = inspectInfo.Config || {};
  const restartCount = inspectInfo.RestartCount || 0;

  if (state.OOMKilled) {
    findings.push({
      severity: 'critical',
      category: 'container_failure',
      code: 'oom_killed',
      title: `Container ${name} mengalami OOMKilled (Kehabisan RAM)`,
      summary: `Container ${name} dihentikan paksa oleh kernel Linux karena kehabisan memori.`,
      manualSteps: [
        `Periksa penggunaan memori container: docker stats ${name}`,
        'Tambahkan batas memori (`mem_limit`) dan perbaiki memory leak aplikasi atau tambah swap/RAM server.',
      ],
      autoAction: { type: 'RESTART_CONTAINER', label: `Restart Container ${name}`, target: name, risk: 'medium' },
    });
  } else if (state.Restarting || (state.Status === 'exited' && state.ExitCode !== 0)) {
    findings.push({
      severity: 'critical',
      category: 'container_failure',
      code: 'crashed',
      title: `Container ${name} Crash / Restarting (Exit Code ${state.ExitCode})`,
      summary: `Container ${name} tidak berjalan normal (status: ${state.Status}, restartCount: ${restartCount}).`,
      manualSteps: [
        `Cek log error terakhir: docker logs --tail 100 ${name}`,
        `Coba restart setelah cek dependency DB/Redis: docker restart ${name}`,
      ],
      autoAction: { type: 'RESTART_CONTAINER', label: `Restart Container ${name}`, target: name, risk: 'medium' },
    });
  } else if (state.Health?.Status === 'unhealthy') {
    findings.push({
      severity: 'high',
      category: 'container_failure',
      code: 'unhealthy',
      title: `Container ${name} berstatus Unhealthy`,
      summary: `Healthcheck Docker gagal untuk container ${name}. Layanan web/API di dalamnya mungkin gagal merespons.`,
      manualSteps: [`Periksa log healthcheck: docker inspect --format='{{json .State.Health}}' ${name}`],
      autoAction: { type: 'RESTART_CONTAINER', label: `Restart Container ${name}`, target: name, risk: 'medium' },
    });
  }

  if (hostCfg.Privileged) {
    findings.push({
      severity: 'critical',
      category: 'docker_security',
      code: 'privileged',
      title: `Container ${name} berjalan dalam mode PRIVILEGED`,
      summary: `Container ${name} memiliki hak penuh host Linux; jika aplikasi web ditembus, penyerang langsung menguasai seluruh server.`,
      manualSteps: [
        `Hapus 'privileged: true' dari docker-compose.yml layanan ${name}.`,
        'Gunakan `cap_drop: [ALL]` dan hanya tambahkan capability minimal yang dibutuhkan.',
      ],
    });
  }

  const mounts = inspectInfo.Mounts || [];
  const hasDockerSock = mounts.some((m) => m.Source === '/var/run/docker.sock');
  if (hasDockerSock && !/aegis|traefik|watchtower|portainer/i.test(name)) {
    findings.push({
      severity: 'high',
      category: 'docker_security',
      code: 'docker_sock_mount',
      title: `Container aplikasi ${name} me-mount /var/run/docker.sock`,
      summary: `Mount docker.sock memberi akses root penuh ke Docker daemon host apabila container ini mengalami RCE.`,
      manualSteps: [
        'Lepaskan mount `/var/run/docker.sock` dari container aplikasi web yang tidak membutuhkannya.',
        'Jika butuh metadata container, gunakan Docker Socket Proxy read-only.',
      ],
    });
  }

  // Check exposed ports on 0.0.0.0
  const portBindings = hostCfg.PortBindings || {};
  for (const [containerPort, bindings] of Object.entries(portBindings)) {
    const portNum = parseInt(containerPort, 10);
    for (const b of bindings || []) {
      const hostIp = b.HostIp || '0.0.0.0';
      if ((hostIp === '0.0.0.0' || hostIp === '::' || hostIp === '') && (SENSITIVE_DB_PORTS.has(portNum) || portNum === 81)) {
        const isNpmAdmin = portNum === 81;
        findings.push({
          severity: isNpmAdmin ? 'high' : 'critical',
          category: isNpmAdmin ? 'nginx_misconfig' : 'db_theft',
          code: `exposed_port_${portNum}`,
          title: `Port Sensitif ${portNum} Container ${name} Terekspos ke Publik (0.0.0.0:${b.HostPort})`,
          summary: isNpmAdmin
            ? `Panel admin Nginx Proxy Manager (:81) terbuka ke semua IP publik (0.0.0.0) dan rentan brute-force.`
            : `Port database/cache ${portNum} (${name}) di-bind ke 0.0.0.0:${b.HostPort}! Penyerang dari internet dapat langsung mencoba brute-force atau mencuri database.`,
          manualSteps: [
            `Edit docker-compose.yml pada layanan ${name}: ubah ports menjadi "127.0.0.1:${b.HostPort}:${portNum}" atau hapus port host jika hanya diakses lewat 'production_network'.`,
            `Blokir port ${b.HostPort} di UFW: sudo ufw deny ${b.HostPort}/tcp`,
            'Terapkan perubahan dengan `docker compose up -d`.',
          ],
          autoAction: b.HostPort && /^\d+$/.test(String(b.HostPort))
            ? { type: 'BLOCK_PORT_UFW', label: `Tutup Port ${b.HostPort} dari Publik via UFW`, target: String(b.HostPort), risk: 'medium' }
            : null,
        });
      }
    }
  }

  if (!config.User || config.User === '0' || config.User === 'root') {
    findings.push({
      severity: 'low',
      category: 'docker_security',
      code: 'root_user',
      title: `Container ${name} berjalan sebagai user root`,
      summary: `Menjalankan proses web/DB sebagai UID 0 meningkatkan dampak jika terjadi kerentanan aplikasi.`,
      manualSteps: ['Tambahkan directive `USER nonroot` pada Dockerfile atau `user: "1000:1000"` di docker-compose.yml.'],
    });
  }

  return findings;
}

export async function collectDockerInventory(node, db) {
  if (!node || node.mode === 'local') {
    const socketPath = node?.docker_socket_path || '/var/run/docker.sock';
    if (!fs.existsSync(socketPath)) {
      return {
        connected: false,
        reason: `Docker socket tidak ditemukan di ${socketPath}`,
        containers: [],
        networks: [],
      };
    }
    try {
      const list = await dockerSocketRequest(socketPath, 'GET', '/containers/json?all=1');
      const networks = await dockerSocketRequest(socketPath, 'GET', '/networks');
      const containers = [];
      const activeExposureKeys = new Set();
      for (const c of list) {
        const inspect = await dockerSocketRequest(socketPath, 'GET', `/containers/${c.Id}/json`);
        let stats = null;
        if (c.State === 'running') {
          try {
            stats = await dockerSocketRequest(socketPath, 'GET', `/containers/${c.Id}/stats?stream=false`, 4000);
          } catch {
            stats = null;
          }
        }
        const parsed = formatContainerInspect(inspect, stats);
        const findings = auditContainerPosture(inspect);
        parsed.findings = findings;
        containers.push(parsed);

        if (db) {
          for (const f of findings) {
            if (f.severity === 'critical' || f.severity === 'high') {
              const dedupeKey = `docker:${parsed.name}:${f.code}`;
              if (f.code.startsWith('exposed_port_')) activeExposureKeys.add(dedupeKey);
              await upsertAlert(db, {
                dedupeKey,
                source: 'docker',
                assetType: 'container',
                assetName: parsed.name,
                severity: f.severity,
                category: f.category,
                title: f.title,
                summary: f.summary,
                technicalEvidence: {
                  containerId: parsed.shortId,
                  image: parsed.image,
                  state: parsed.state,
                  ports: parsed.ports,
                  mounts: parsed.mounts,
                },
                impactDescription: f.summary,
                manualSteps: f.manualSteps,
                autoActions: f.autoAction ? [f.autoAction] : [],
              });
            }
          }
        }
      }
      if (db) {
        const exposureAlerts = await db.prepare(`
          SELECT id, dedupe_key FROM alerts
          WHERE source = 'docker' AND dedupe_key LIKE 'docker:%:exposed_port_%'
            AND status IN ('open', 'acknowledged', 'mitigated')
        `).all();
        const resolvedAt = new Date().toISOString();
        for (const alert of exposureAlerts) {
          if (activeExposureKeys.has(alert.dedupe_key)) continue;
          await db.prepare(`
            UPDATE alerts SET status = 'resolved', resolved_at = ?, resolved_by = 'docker_posture_monitor'
            WHERE id = ? AND status IN ('open', 'acknowledged', 'mitigated')
          `).run(resolvedAt, alert.id);
        }
      }
      return {
        connected: true,
        containers,
        networks: Array.isArray(networks) ? networks.map((n) => ({ id: n.Id.slice(0, 12), name: n.Name, driver: n.Driver })) : [],
      };
    } catch (err) {
      return { connected: false, reason: err.message, containers: [], networks: [] };
    }
  }

  // Remote SSH Docker collector
  const res = await runNodeCommand(node, 'docker', ['ps', '-a', '--format', '{{json .}}']);
  if (!res.ok) {
    return { connected: false, reason: res.stderr || 'Gagal menjalankan docker ps via SSH', containers: [], networks: [] };
  }
  const rows = res.stdout.split(/\r?\n/).filter(Boolean);
  const containers = [];
  for (const line of rows) {
    try {
      const item = JSON.parse(line);
      const insp = await runNodeCommand(node, 'docker', ['inspect', item.ID]);
      if (insp.ok) {
        const [inspect] = JSON.parse(insp.stdout);
        const parsed = formatContainerInspect(inspect, null);
        parsed.findings = auditContainerPosture(inspect);
        containers.push(parsed);
      }
    } catch {
      // skip malformed line
    }
  }
  return { connected: true, containers, networks: [] };
}

/** Register reachable PostgreSQL containers as monitoring targets without exposing their env values. */
export async function discoverDockerPostgresTargets(db, config, node) {
  if (node?.mode === 'ssh') return { added: 0, reason: 'Auto-discovery PostgreSQL Docker berjalan pada node lokal.' };
  const socketPath = node?.docker_socket_path || config.dockerSocketPath || '/var/run/docker.sock';
  if (!fs.existsSync(socketPath)) return { added: 0, reason: 'Docker socket tidak tersedia.' };
  try {
    const containers = await dockerSocketRequest(socketPath, 'GET', '/containers/json?all=0');
    const inDocker = fs.existsSync('/.dockerenv');
    let appNetworks = new Set();
    if (inDocker) {
      try {
        const appInspect = await dockerSocketRequest(socketPath, 'GET', '/containers/aegisweb/json');
        appNetworks = new Set(Object.keys(appInspect.NetworkSettings?.Networks || {}));
      } catch {
        appNetworks = new Set();
      }
    }
    const defaultNode = await db.prepare('SELECT id FROM server_nodes WHERE is_default = 1 LIMIT 1').get();
    let added = 0;
    for (const item of containers) {
      const inspect = await dockerSocketRequest(socketPath, 'GET', `/containers/${item.Id}/json`);
      const image = String(inspect.Config?.Image || '');
      const containerName = String(inspect.Name || '').replace(/^\//, '');
      if (!/(^|\/)postgres(?::|$)/i.test(image) || !validateContainerName(containerName)) continue;
      const env = Object.fromEntries((inspect.Config?.Env || []).map((entry) => {
        const splitAt = entry.indexOf('=');
        return splitAt < 0 ? [entry, ''] : [entry.slice(0, splitAt), entry.slice(splitAt + 1)];
      }));
      const username = env.POSTGRES_USER || config.pgDefaultUser;
      const password = env.POSTGRES_PASSWORD || config.pgDefaultPassword || '';
      const dbName = env.POSTGRES_DB || 'postgres';
      if (!username || !password) continue;

      let host;
      let port = 5432;
      if (inDocker) {
        const networks = Object.keys(inspect.NetworkSettings?.Networks || {});
        const commonNetwork = networks.find((network) => appNetworks.has(network));
        if (!commonNetwork) continue;
        host = inspect.Config?.Labels?.['com.docker.compose.service'] || containerName;
      } else {
        const bindings = inspect.NetworkSettings?.Ports?.['5432/tcp'] || [];
        const binding = bindings.find((entry) => entry?.HostPort);
        if (!binding) continue;
        host = !binding.HostIp || binding.HostIp === '0.0.0.0' || binding.HostIp === '::' ? '127.0.0.1' : binding.HostIp;
        port = Number(binding.HostPort);
      }

      const name = `docker:${containerName}`.slice(0, 64);
      const existing = await db.prepare('SELECT id FROM db_targets WHERE name = ?').get(name);
      if (existing) {
        await db.prepare('UPDATE db_targets SET via_docker_exec = 1 WHERE id = ?').run(existing.id);
        continue;
      }
      await db.prepare(`
        INSERT INTO db_targets (
          node_id, name, engine, host, port, db_name, username, password_enc,
          container_name, ssl_mode, via_docker_exec, created_at
        ) VALUES (?, ?, 'postgres', ?, ?, ?, ?, ?, ?, 'prefer', 1, ?)
      `).run(
        defaultNode?.id || null, name, host, port, dbName, username,
        encryptSecret(password, config.masterKey), containerName, new Date().toISOString()
      );
      added += 1;
    }
    return { added, reason: '' };
  } catch (err) {
    return { added: 0, reason: err.message };
  }
}

function formatContainerInspect(inspect, stats) {
  const name = (inspect.Name || '').replace(/^\//, '');
  const state = inspect.State || {};
  const hostCfg = inspect.HostConfig || {};
  const ports = [];
  for (const [cPort, bindings] of Object.entries(hostCfg.PortBindings || {})) {
    for (const b of bindings || []) {
      ports.push(`${b.HostIp || '0.0.0.0'}:${b.HostPort}->${cPort}`);
    }
  }
  let cpuPercent = null;
  let memUsageMb = null;
  let memLimitMb = null;
  if (stats && stats.memory_stats) {
    const usage = stats.memory_stats.usage || 0;
    const cache = stats.memory_stats.stats?.cache || stats.memory_stats.stats?.inactive_file || 0;
    memUsageMb = Math.round(Math.max(0, usage - cache) / 1024 / 1024);
    memLimitMb = Math.round((stats.memory_stats.limit || 0) / 1024 / 1024);
    const cpuDelta = (stats.cpu_stats?.cpu_usage?.total_usage || 0) - (stats.precpu_stats?.cpu_usage?.total_usage || 0);
    const sysDelta = (stats.cpu_stats?.system_cpu_usage || 0) - (stats.precpu_stats?.system_cpu_usage || 0);
    const cpus = stats.cpu_stats?.online_cpus || stats.cpu_stats?.cpu_usage?.percpu_usage?.length || 1;
    if (sysDelta > 0 && cpuDelta >= 0) {
      cpuPercent = Number(((cpuDelta / sysDelta) * cpus * 100).toFixed(2));
    }
  }
  return {
    id: inspect.Id,
    shortId: (inspect.Id || '').slice(0, 12),
    name,
    image: inspect.Config?.Image || '',
    state: state.Status || 'unknown',
    running: Boolean(state.Running),
    health: state.Health?.Status || 'none',
    exitCode: state.ExitCode ?? 0,
    oomKilled: Boolean(state.OOMKilled),
    restartCount: inspect.RestartCount || 0,
    startedAt: state.StartedAt,
    ports,
    networks: Object.keys(inspect.NetworkSettings?.Networks || {}),
    mounts: (inspect.Mounts || []).map((m) => `${m.Source} -> ${m.Destination} (${m.RW ? 'rw' : 'ro'})`),
    envMasked: maskEnvEntries(inspect.Config?.Env || []),
    cpuPercent,
    memUsageMb,
    memLimitMb,
    privileged: Boolean(hostCfg.Privileged),
    user: inspect.Config?.User || 'root (default)',
  };
}

export async function controlDockerContainer(node, containerName, action) {
  if (!validateContainerName(containerName)) {
    throw new Error('Nama container tidak valid');
  }
  if (!['start', 'stop', 'restart'].includes(action)) {
    throw new Error('Aksi Docker tidak diizinkan');
  }
  if (!node || node.mode === 'local') {
    const socketPath = node?.docker_socket_path || '/var/run/docker.sock';
    if (fs.existsSync(socketPath)) {
      await dockerSocketRequest(socketPath, 'POST', `/containers/${encodeURIComponent(containerName)}/${action}`, 15000);
      return { ok: true, method: 'docker_socket', message: `Container ${containerName} berhasil di-${action}` };
    }
  }
  const res = await runNodeCommand(node, 'docker', [action, containerName], { timeoutMs: 20000 });
  if (!res.ok) throw new Error(res.stderr || `Gagal ${action} container ${containerName}`);
  return { ok: true, method: 'docker_cli', message: `Container ${containerName} berhasil di-${action}` };
}

export async function getDockerContainerLogs(node, containerName, tail = 150) {
  if (!validateContainerName(containerName)) {
    throw new Error('Nama container tidak valid');
  }
  const safeTail = Math.min(500, Math.max(10, Number(tail) || 150));
  if (!node || node.mode === 'local') {
    const socketPath = node?.docker_socket_path || '/var/run/docker.sock';
    if (fs.existsSync(socketPath)) {
      const text = await dockerSocketRaw(
        socketPath,
        `/containers/${encodeURIComponent(containerName)}/logs?stdout=1&stderr=1&timestamps=1&tail=${safeTail}`
      );
      return sanitizeLogText(text, 24000);
    }
  }
  const res = await runNodeCommand(node, 'docker', ['logs', '--tail', String(safeTail), '--timestamps', containerName]);
  if (!res.ok) throw new Error(res.stderr || 'Gagal mengambil log container');
  return sanitizeLogText(res.stdout + '\n' + res.stderr, 24000);
}
