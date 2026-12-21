import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import pg from 'pg';
import { decryptSecret, sha256Hex } from '../security/crypto.js';
import {
  validateContainerName,
  validatePgIdentifier,
  quotePgIdentifier,
  validateReadOnlySql,
  sanitizeLogText,
  isProtectedIp,
} from '../security/validators.js';
import { getTrustedIps } from '../security/ipTrust.js';
import { upsertAlert } from '../services/threatAnalyzer.js';

const execFileAsync = promisify(execFile);
const { Client } = pg;

function isLoopbackHbaRule(rule) {
  const address = String(rule?.address || '').toLowerCase();
  const netmask = String(rule?.netmask || '').toLowerCase();
  return address === 'localhost' ||
    address === '::1' && (!netmask || netmask === 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') ||
    address === '127.0.0.1' && (!netmask || netmask === '255.255.255.255') ||
    address === '127.0.0.0' && netmask === '255.0.0.0';
}

function isReplicationOnlyHbaRule(rule) {
  return Array.isArray(rule?.database) && rule.database.length === 1 && rule.database[0] === 'replication';
}

function resolveDbPassword(target, config) {
  if (target.password_enc) {
    return decryptSecret(target.password_enc, config.masterKey);
  }
  return config.pgDefaultPassword || '';
}

async function withPgClient(target, config, dbOverride, fn) {
  const password = resolveDbPassword(target, config);
  const client = new Client({
    host: target.host,
    port: Number(target.port || 5432),
    user: target.username || config.pgDefaultUser,
    password,
    database: dbOverride || target.db_name || 'postgres',
    connectionTimeoutMillis: 5000,
    query_timeout: 8000,
    ssl: target.ssl_mode === 'require' ? { rejectUnauthorized: false } : false,
  });
  await client.connect();
  try {
    return await fn(client);
  } finally {
    await client.end().catch(() => {});
  }
}

export function analyzePgExfiltrationIndicators({
  target,
  activities = [],
  roles = [],
  hbaRules = [],
  prevSnapshot = null,
  currTotals = null,
  exposedPublicly = false,
  trustedIps = [],
}) {
  const alerts = [];

  if (exposedPublicly) {
    alerts.push({
      dedupeKey: `pg:${target.id}:exposed_port`,
      source: 'postgres',
      assetType: 'database',
      assetName: target.name,
      severity: 'critical',
      category: 'db_theft',
      title: `Port PostgreSQL (${target.port}) Terekspos ke Publik (0.0.0.0)`,
      summary: `Instance PostgreSQL "${target.name}" menerima koneksi di port ${target.port} pada antarmuka publik. Ini risiko utama pencurian & enkripsi database.`,
      technicalEvidence: { host: target.host, port: target.port },
      impactDescription: 'Penyerang dapat melakukan brute-force password, eksploitasi koneksi langsung, atau mengunduh seluruh isi database dengan pg_dump.',
      manualSteps: [
        'Edit docker/infra/postgres/docker-compose.yml: ubah `"5432:5432"` menjadi `"127.0.0.1:5432:5432"` atau hapus ports jika aplikasi terhubung via `production_network`.',
        `Blokir port ${target.port} di firewall host: sudo ufw deny ${target.port}/tcp`,
        'Pastikan seluruh aplikasi mengakses DB memakai hostname `postgres` di dalam Docker network internal.',
      ],
      autoActions: [
        { type: 'BLOCK_PORT_UFW', label: `Tutup Port ${target.port} di Firewall UFW`, target: String(target.port), risk: 'medium' },
      ],
    });
  }

  // Detect dangerous COPY / pg_dump / external client activity
  for (const act of activities) {
    const query = String(act.query || '');
    const appName = String(act.application_name || '');
    const clientIp = String(act.client_addr || '').split('/')[0];
    if (clientIp && isProtectedIp(clientIp, trustedIps)) continue;
    const isSuspiciousDump =
      /\bcopy\b[\s\S]*\bto\s+(program|stdout)\b/i.test(query) ||
      /pg_dump|pg_dumpall|psql/i.test(appName);
    const isExternalClient =
      clientIp &&
      !isProtectedIp(clientIp, trustedIps) &&
      !/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(clientIp);

    if (/\bcopy\b[\s\S]*\bto\s+program\b/i.test(query) || (isSuspiciousDump && isExternalClient)) {
      alerts.push({
        dedupeKey: `pg:${target.id}:exfil_pid:${act.pid}`,
        source: 'postgres',
        assetType: 'database',
        assetName: `${target.name} (${act.datname || 'postgres'})`,
        severity: 'critical',
        category: 'db_theft',
        title: `INDIKASI PENCURIAN DATABASE: Sesi ${appName || 'SQL'} mencurigakan (PID ${act.pid})`,
        summary: `User "${act.usename}" dari IP ${clientIp || 'lokal'} menjalankan query/dump berisiko eksfiltrasi pada database ${act.datname}.`,
        technicalEvidence: {
          pid: act.pid,
          usename: act.usename,
          datname: act.datname,
          clientAddr: clientIp || 'local',
          applicationName: appName,
          durationSec: act.duration_sec,
          querySnippet: sanitizeLogText(query, 350),
        },
        impactDescription: 'Data tabel sensitif dapat sedang diekspor keluar server (pencurian database) atau terjadi eksekusi perintah OS via COPY TO PROGRAM.',
        manualSteps: [
          `Putus sesi segera di PostgreSQL: SELECT pg_terminate_backend(${act.pid});`,
          `Bekukan role mencurigakan: ALTER ROLE ${act.usename} NOLOGIN;`,
          `Jika dari IP eksternal (${clientIp}), blokir IP di UFW: sudo ufw insert 1 deny from ${clientIp}`,
          'Periksa audit log & ganti seluruh kredensial database terkait.',
        ],
        autoActions: [
          {
            type: 'TERMINATE_DB_SESSION',
            label: `Putus Sesi PID ${act.pid}`,
            target: `${target.id}:${act.pid}`,
            risk: 'medium',
          },
          ...(isExternalClient
            ? [{ type: 'BLOCK_IP_FIREWALL', label: `Blokir IP ${clientIp}`, target: clientIp, risk: 'medium' }]
            : []),
          ...(act.usename && validatePgIdentifier(act.usename)
            ? [{ type: 'LOCK_DB_ROLE', label: `Kunci Role ${act.usename}`, target: `${target.id}:${act.usename}`, risk: 'high' }]
            : []),
        ],
      });
    }
  }

  // Detect massive tuple read / dump spike between snapshots
  if (prevSnapshot && currTotals) {
    const deltaReturned = Number(currTotals.tup_returned) - Number(prevSnapshot.tup_returned);
    if (deltaReturned > 1_000_000) {
      alerts.push({
        dedupeKey: `pg:${target.id}:tuple_spike`,
        source: 'postgres',
        assetType: 'database',
        assetName: target.name,
        severity: 'high',
        category: 'db_theft',
        title: `Lonjakan Pembacaan Data Massal pada ${target.name} (+${deltaReturned.toLocaleString('id-ID')} baris)`,
        summary: `Terjadi lonjakan pembacaan baris (${deltaReturned.toLocaleString('id-ID')} tuple) dalam satu interval pantauan. Periksa apakah sedang terjadi dump/scraping database.`,
        technicalEvidence: {
          previousTupReturned: prevSnapshot.tup_returned,
          currentTupReturned: currTotals.tup_returned,
          deltaReturned,
        },
        impactDescription: 'Pembacaan massal di luar jadwal backup dapat menandakan eksfiltrasi data atau query tanpa indeks yang melumpuhkan DB.',
        manualSteps: [
          'Cek tab Aktivitas Query untuk melihat sesi aktif dengan durasi terlama.',
          'Bandingkan dengan jadwal backup otomatis (`postgres_manager.sh`).',
        ],
        autoActions: [],
      });
    }
  }

  // Trust on public/non-loopback ranges is critical. Loopback trust is scoped
  // to the database container's own network namespace and must not be reported
  // as a remote passwordless login. Keep it visible at a lower severity.
  for (const rule of hbaRules) {
    if (rule.auth_method === 'trust' && rule.type !== 'local') {
      const loopbackOnly = isLoopbackHbaRule(rule);
      const replicationOnly = isReplicationOnlyHbaRule(rule);
      const severity = loopbackOnly ? (replicationOnly ? 'low' : 'medium') : 'critical';
      const scope = loopbackOnly
        ? replicationOnly ? 'khusus replikasi pada loopback' : 'hanya loopback PostgreSQL'
        : `alamat ${rule.address || 'tidak diketahui'}`;
      alerts.push({
        dedupeKey: `pg:${target.id}:hba_trust:${rule.line_number}`,
        source: 'postgres',
        assetType: 'database',
        assetName: target.name,
        severity,
        category: 'db_theft',
        title: loopbackOnly
          ? `Auth "trust" pada ${scope}`
          : `pg_hba.conf Mengizinkan Auth "trust" dari ${rule.address || 'jaringan non-lokal'}`,
        summary: loopbackOnly
          ? `Baris ${rule.line_number} memakai trust untuk ${scope}. Aturan ${rule.database?.join(', ') || 'database'} hanya cocok dari namespace jaringan PostgreSQL sendiri; ini bukan akses dari internet.`
          : `Baris ${rule.line_number} memakai trust untuk ${rule.database?.join(', ') || 'database'} dari ${rule.address || 'jaringan non-lokal'}. Klien yang cocok dapat masuk tanpa password.`,
        technicalEvidence: { ...rule, classification: loopbackOnly ? 'loopback_trust_only' : 'remote_trust_rule' },
        impactDescription: loopbackOnly
          ? 'Aturan ini tidak menerima koneksi dari alamat jaringan luar. Risikonya terbatas pada proses yang sudah berjalan di namespace container PostgreSQL.'
          : 'Klien dari rentang alamat ini dapat mencoba login sebagai role PostgreSQL tanpa password; dampak bergantung pada hak akses role yang diminta.',
        manualSteps: loopbackOnly
          ? [
              'Tidak perlu membuka akses jaringan untuk aturan ini. Jika ingin menghapus trust lokal, pastikan semua proses lokal memakai password sebelum menggantinya dengan `scram-sha-256`.',
              'Pertahankan aturan `host all all all scram-sha-256` yang membatasi koneksi non-loopback dengan password.',
            ]
          : [
              'Ganti `trust` dengan `scram-sha-256` dan batasi alamat ke CIDR aplikasi yang memang memerlukan koneksi.',
              'Pastikan setiap role aplikasi memiliki password SCRAM dan kliennya mendukung SCRAM sebelum reload.',
              'Validasi `pg_hba_file_rules`, lalu reload PostgreSQL dengan `SELECT pg_reload_conf();`.',
            ],
        autoActions: [],
      });
    }
  }

  // Detect superusers without password expiration or unexpected extra superusers
  const superusers = roles.filter((r) => r.rolsuper && r.rolcanlogin);
  if (superusers.length > 2) {
    alerts.push({
      dedupeKey: `pg:${target.id}:too_many_superusers`,
      source: 'postgres',
      assetType: 'database',
      assetName: target.name,
      severity: 'medium',
      category: 'db_theft',
      title: `Terlalu Banyak Role Superuser Aktif (${superusers.length} role)`,
      summary: `Ditemukan ${superusers.length} role PostgreSQL dengan hak SUPERUSER + LOGIN: ${superusers.map((r) => r.rolname).join(', ')}.`,
      technicalEvidence: { superusers },
      impactDescription: 'Prinsip least-privilege dilanggar; setiap aplikasi web seharusnya memakai role terpisah per database tanpa hak SUPERUSER.',
      manualSteps: [
        'Buat role khusus per aplikasi: `CREATE ROLE app_user WITH LOGIN PASSWORD ... NOSUPERUSER NOCREATEDB NOCREATEROLE;`',
        'Cabut hak superuser dari role aplikasi: `ALTER ROLE <nama_role> NOSUPERUSER;`',
      ],
      autoActions: [],
    });
  }

  return alerts;
}

export async function inspectPostgresTarget(target, config, db, { exposedPublicly = false } = {}) {
  try {
    const data = await withPgClient(target, config, 'postgres', async (client) => {
      const verRes = await client.query('SELECT version() AS version');
      const dbsRes = await client.query(`
        SELECT datname,
               pg_database_size(datname)::bigint AS size_bytes,
               pg_catalog.pg_get_userbyid(datdba) AS owner,
               (SELECT numbackends FROM pg_stat_database s WHERE s.datname = d.datname) AS connections,
               (SELECT tup_returned FROM pg_stat_database s WHERE s.datname = d.datname)::bigint AS tup_returned,
               (SELECT tup_fetched FROM pg_stat_database s WHERE s.datname = d.datname)::bigint AS tup_fetched,
               (SELECT xact_commit FROM pg_stat_database s WHERE s.datname = d.datname)::bigint AS xact_commit
        FROM pg_database d
        WHERE datistemplate = false
        ORDER BY size_bytes DESC
      `);

      const actRes = await client.query(`
        SELECT pid, usename, datname,
               host(client_addr) AS client_addr,
               application_name, state, wait_event_type, wait_event,
               EXTRACT(EPOCH FROM (now() - query_start))::int AS duration_sec,
               LEFT(query, 500) AS query
        FROM pg_stat_activity
        WHERE pid <> pg_backend_pid()
        ORDER BY query_start ASC NULLS LAST
        LIMIT 50
      `);

      const rolesRes = await client.query(`
        SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolcanlogin, rolbypassrls,
               rolconnlimit, rolvaliduntil
        FROM pg_roles
        WHERE rolname NOT LIKE 'pg_%'
        ORDER BY rolsuper DESC, rolname ASC
      `);

      let hbaRules = [];
      try {
        const hbaRes = await client.query(`
          SELECT line_number, type, database, user_name, address, netmask, auth_method
          FROM pg_hba_file_rules
          WHERE error IS NULL
          LIMIT 40
        `);
        hbaRules = hbaRes.rows;
      } catch {
        hbaRules = [];
      }

      return {
        version: verRes.rows[0]?.version || '',
        databases: dbsRes.rows,
        activities: actRes.rows,
        roles: rolesRes.rows,
        hbaRules,
      };
    });

    const totals = data.databases.reduce(
      (acc, d) => {
        acc.tup_fetched += Number(d.tup_fetched || 0);
        acc.tup_returned += Number(d.tup_returned || 0);
        acc.xact_commit += Number(d.xact_commit || 0);
        acc.connections_count += Number(d.connections || 0);
        acc.db_size_bytes += Number(d.size_bytes || 0);
        return acc;
      },
      { tup_fetched: 0, tup_returned: 0, xact_commit: 0, connections_count: 0, db_size_bytes: 0 }
    );

    let prevSnapshot = null;
    if (db) {
      prevSnapshot = await db
        .prepare('SELECT * FROM db_telemetry_snapshots WHERE db_target_id = ? ORDER BY id DESC LIMIT 1')
        .get(target.id);

      await db.prepare(`
        INSERT INTO db_telemetry_snapshots (
          db_target_id, captured_at, tup_fetched, tup_returned, xact_commit, connections_count, db_size_bytes
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(
        target.id,
        new Date().toISOString(),
        totals.tup_fetched,
        totals.tup_returned,
        totals.xact_commit,
        totals.connections_count,
        totals.db_size_bytes
      );
    }

    const alerts = analyzePgExfiltrationIndicators({
      target,
      activities: data.activities,
      roles: data.roles,
      hbaRules: data.hbaRules,
      prevSnapshot,
      currTotals: totals,
      exposedPublicly,
      trustedIps: await getTrustedIps(db),
    });

    const securityScore = Math.max(20, 100 - alerts.reduce((s, a) => s + (a.severity === 'critical' ? 30 : a.severity === 'high' ? 18 : 8), 0));

    if (db) {
      for (const a of alerts) {
        await upsertAlert(db, a);
        if (a.technicalEvidence?.classification === 'loopback_trust_only') {
          await db.prepare(`
            UPDATE alerts SET status = 'resolved', resolved_at = ?, resolved_by = 'postgres_posture_monitor'
            WHERE dedupe_key = ? AND status IN ('open', 'acknowledged', 'mitigated')
          `).run(new Date().toISOString(), a.dedupeKey);
        }
      }
      await db.prepare('UPDATE db_targets SET status = ?, security_score = ?, last_checked_at = ?, last_error = ? WHERE id = ?')
        .run('connected', securityScore, new Date().toISOString(), '', target.id);
    }

    return {
      connected: true,
      securityScore,
      totals,
      ...data,
      alertsCount: alerts.length,
    };
  } catch (err) {
    if (db) {
      await db.prepare('UPDATE db_targets SET status = ?, last_checked_at = ?, last_error = ? WHERE id = ?')
        .run('unreachable', new Date().toISOString(), sanitizeLogText(err.message, 400), target.id);
    }
    return {
      connected: false,
      error: sanitizeLogText(err.message, 400),
      databases: [],
      activities: [],
      roles: [],
      hbaRules: [],
    };
  }
}

export async function inspectPostgresDatabaseTables(target, config, dbName) {
  if (!validatePgIdentifier(dbName)) throw new Error('Nama database tidak valid');
  return withPgClient(target, config, dbName, async (client) => {
    const res = await client.query(`
      SELECT schemaname,
             relname AS table_name,
             n_live_tup::bigint AS live_rows,
             n_dead_tup::bigint AS dead_rows,
             seq_scan::bigint AS seq_scans,
             idx_scan::bigint AS idx_scans,
             pg_total_relation_size(relid)::bigint AS total_bytes
      FROM pg_stat_user_tables
      ORDER BY total_bytes DESC
      LIMIT 100
    `);
    return res.rows;
  });
}

export async function executeSafeReadOnlyQuery(target, config, dbName, rawSql) {
  if (!validatePgIdentifier(dbName)) throw new Error('Nama database tidak valid');
  const check = validateReadOnlySql(rawSql);
  if (!check.ok) throw new Error(check.reason);

  return withPgClient(target, config, dbName, async (client) => {
    await client.query('BEGIN READ ONLY');
    await client.query("SET LOCAL statement_timeout = '5000'");
    try {
      const result = await client.query(check.sql);
      await client.query('ROLLBACK');
      return {
        columns: result.fields.map((f) => f.name),
        rows: result.rows.slice(0, 200),
        rowCount: result.rowCount,
        truncated: result.rows.length > 200,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    }
  });
}

export async function terminatePostgresSession(target, config, pid) {
  const numericPid = Number(pid);
  if (!Number.isInteger(numericPid) || numericPid <= 0) throw new Error('PID PostgreSQL tidak valid');
  return withPgClient(target, config, 'postgres', async (client) => {
    const res = await client.query('SELECT pg_terminate_backend($1) AS terminated', [numericPid]);
    return { terminated: Boolean(res.rows[0]?.terminated), pid: numericPid };
  });
}

export async function setPostgresRoleLogin(target, config, roleName, allowLogin) {
  if (!validatePgIdentifier(roleName)) throw new Error('Nama role tidak valid');
  if (roleName === (target.username || config.pgDefaultUser)) {
    throw new Error('Tidak dapat mengunci role admin yang sedang dipakai oleh AegisWeb');
  }
  const qRole = quotePgIdentifier(roleName);
  const sql = allowLogin ? `ALTER ROLE ${qRole} LOGIN` : `ALTER ROLE ${qRole} NOLOGIN`;
  return withPgClient(target, config, 'postgres', async (client) => {
    await client.query(sql);
    return { roleName, allowLogin };
  });
}

export async function createPostgresBackup(target, config, db, dbName, actorUsername = 'system') {
  if (!validatePgIdentifier(dbName)) throw new Error('Nama database tidak valid');
  const password = resolveDbPassword(target, config);
  fs.mkdirSync(config.backupRoot, { recursive: true, mode: 0o700 });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const filePath = path.join(config.backupRoot, `${dbName}_${stamp}.backup.gz`);

  let dumpBuffer;
  if (target.via_docker_exec && target.container_name) {
    if (!validateContainerName(target.container_name)) throw new Error('Nama container PostgreSQL tidak valid');
    const { stdout } = await execFileAsync(
      'docker',
      ['exec', target.container_name, 'pg_dump', '-U', target.username || config.pgDefaultUser, '-Fc', dbName],
      { shell: false, encoding: 'buffer', maxBuffer: 256 * 1024 * 1024, timeout: 120000 }
    );
    dumpBuffer = stdout;
  } else {
    const { stdout } = await execFileAsync(
      'pg_dump',
      ['-h', target.host, '-p', String(target.port || 5432), '-U', target.username || config.pgDefaultUser, '-Fc', dbName],
      {
        shell: false,
        encoding: 'buffer',
        maxBuffer: 256 * 1024 * 1024,
        timeout: 120000,
        env: { ...process.env, PGPASSWORD: password },
      }
    );
    dumpBuffer = stdout;
  }

  const gzipped = zlib.gzipSync(dumpBuffer);
  fs.writeFileSync(filePath, gzipped, { mode: 0o600 });
  const sha256 = sha256Hex(gzipped);
  const now = new Date().toISOString();

  const res = await db.prepare(`
    INSERT INTO backups_registry (db_target_id, db_name, file_path, size_bytes, sha256_hash, status, verified_at, created_by, created_at)
    VALUES (?, ?, ?, ?, ?, 'verified', ?, ?, ?)
  `).run(target.id, dbName, filePath, gzipped.length, sha256, now, actorUsername, now);

  return {
    id: Number(res.lastInsertRowid),
    dbName,
    filePath,
    sizeBytes: gzipped.length,
    sha256,
    createdAt: now,
  };
}

export async function verifyBackupArtifact(db, backupId) {
  const row = await db.prepare('SELECT * FROM backups_registry WHERE id = ?').get(backupId);
  if (!row) throw new Error('Data backup tidak ditemukan');
  if (!fs.existsSync(row.file_path)) {
    await db.prepare('UPDATE backups_registry SET status = ? WHERE id = ?').run('missing', row.id);
    return { valid: false, reason: 'File backup tidak ditemukan di disk', filePath: row.file_path };
  }
  const content = fs.readFileSync(row.file_path);
  const hash = sha256Hex(content);
  const checksumRecorded = Boolean(row.sha256_hash);
  const match = !checksumRecorded || hash === row.sha256_hash;
  let payloadOk = false;
  try {
    const payload = /\.gz$/i.test(row.file_path) ? zlib.gunzipSync(content) : content;
    payloadOk = payload.length > 0;
  } catch {
    payloadOk = false;
  }
  const valid = match && payloadOk;
  const now = new Date().toISOString();
  await db.prepare('UPDATE backups_registry SET status = ?, verified_at = ? WHERE id = ?')
    .run(valid ? 'verified' : 'corrupted', now, row.id);
  if (valid && !checksumRecorded) await db.prepare('UPDATE backups_registry SET sha256_hash = ? WHERE id = ?').run(hash, row.id);
  return { valid, checksumMatch: match, checksumRecorded, payloadReadable: payloadOk, actualSha256: hash, expectedSha256: row.sha256_hash, verifiedAt: now };
}

const BACKUP_EXTENSIONS = /\.(?:backup\.gz|dump|backup|sql\.gz|sql)$/i;

export async function discoverBackupArtifacts(db, config) {
  fs.mkdirSync(config.backupRoot, { recursive: true, mode: 0o700 });
  const root = fs.realpathSync(config.backupRoot);
  const found = [];
  const walkAsync = async (directory, depth = 0) => {
    if (depth > 3) return;
    let entries;
    try { entries = fs.readdirSync(directory, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (entry.name.startsWith('.')) continue;
      const candidate = path.join(directory, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) { await walkAsync(candidate, depth + 1); continue; }
      if (!entry.isFile() || !BACKUP_EXTENSIONS.test(entry.name)) continue;
      const fullPath = path.resolve(candidate);
      if (!fullPath.startsWith(`${root}${path.sep}`)) continue;
      const stat = fs.statSync(fullPath);
      const existing = await db.prepare('SELECT id, db_name, created_by FROM backups_registry WHERE file_path = ?').get(fullPath);
      const displayName = entry.name.replace(/\.(?:backup\.gz|dump|backup|sql\.gz|sql)$/i, '').replace(/_latest$/i, '');
      if (existing) {
        if (existing.created_by === 'discovery' && existing.db_name !== displayName) {
          await db.prepare('UPDATE backups_registry SET db_name = ?, size_bytes = ? WHERE id = ?').run(displayName.slice(0, 63) || 'unknown', stat.size, existing.id);
        }
        continue;
      }
      const result = await db.prepare(`
        INSERT INTO backups_registry (db_target_id, db_name, file_path, size_bytes, sha256_hash, status, verified_at, created_by, created_at)
        VALUES (NULL, ?, ?, ?, '', 'discovered', NULL, 'discovery', ?)
      `).run(displayName.slice(0, 63) || 'unknown', fullPath, stat.size, stat.mtime.toISOString());
      found.push(Number(result.lastInsertRowid));
    }
  };
  await walkAsync(root);
  return found;
}

export function resolveBackupFile(filePath, config) {
  const root = fs.realpathSync(config.backupRoot);
  const resolved = path.resolve(filePath);
  if (!resolved.startsWith(`${root}${path.sep}`) || !fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    throw new Error('File backup harus berada di dalam lokasi penyimpanan backup yang dikonfigurasi');
  }
  const actual = fs.realpathSync(resolved);
  if (!actual.startsWith(`${root}${path.sep}`)) throw new Error('Lokasi backup tidak valid');
  return actual;
}

export async function copyOrMoveBackup(db, backup, config, destinationName, move = false) {
  const source = resolveBackupFile(backup.file_path, config);
  const name = String(destinationName || '').trim();
  const segments = name.split(/[\\/]/);
  if (!segments.length || segments.some((segment) => !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,100}$/.test(segment) || segment === '.' || segment === '..')) {
    throw new Error('Lokasi tujuan harus berupa nama folder/file relatif tanpa .. atau karakter khusus');
  }
  const root = fs.realpathSync(config.backupRoot);
  const destination = path.resolve(root, ...segments);
  if (!destination.startsWith(`${root}${path.sep}`)) throw new Error('Lokasi tujuan tidak valid');
  fs.mkdirSync(path.dirname(destination), { recursive: true, mode: 0o700 });
  if (!fs.realpathSync(path.dirname(destination)).startsWith(`${root}${path.sep}`)) throw new Error('Folder tujuan harus berada di lokasi backup yang dikonfigurasi');
  if (fs.existsSync(destination)) throw new Error('File tujuan sudah ada; gunakan nama lain');
  if (move) {
    try { fs.renameSync(source, destination); }
    catch (err) {
      if (err.code !== 'EXDEV') throw err;
      fs.copyFileSync(source, destination, fs.constants.COPYFILE_EXCL);
      fs.unlinkSync(source);
    }
  } else fs.copyFileSync(source, destination, fs.constants.COPYFILE_EXCL);
  await db.prepare('UPDATE backups_registry SET file_path = ?, size_bytes = ? WHERE id = ?')
    .run(move ? destination : backup.file_path, fs.statSync(move ? destination : source).size, backup.id);
  if (!move) {
    const result = await db.prepare(`
      INSERT INTO backups_registry (db_target_id, db_name, file_path, size_bytes, sha256_hash, status, verified_at, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(backup.db_target_id, backup.db_name, destination, fs.statSync(destination).size, backup.sha256_hash, backup.status, backup.verified_at, backup.created_by, new Date().toISOString());
    return { id: Number(result.lastInsertRowid), filePath: destination, moved: false };
  }
  return { id: backup.id, filePath: destination, moved: true };
}

export async function restorePostgresBackup(target, config, backupPath, dbName) {
  if (!validatePgIdentifier(dbName)) throw new Error('Nama database tujuan tidak valid');
  if (target.via_docker_exec && !validateContainerName(target.container_name)) throw new Error('Nama container PostgreSQL tidak valid');
  const source = resolveBackupFile(backupPath, config);
  const isGzip = /\.gz$/i.test(source);
  const isSql = /\.sql(?:\.gz)?$/i.test(source);
  if (!isSql && !/\.(?:dump|backup)(?:\.gz)?$/i.test(source)) throw new Error('Format file tidak dikenal. Gunakan backup PostgreSQL .dump, .backup, atau .sql');
  const password = resolveDbPassword(target, config);
  const baseArgs = target.via_docker_exec && target.container_name
    ? ['exec', '-i', target.container_name, isSql ? 'psql' : 'pg_restore', ...(isSql ? ['-v', 'ON_ERROR_STOP=1', '--single-transaction'] : ['--clean', '--if-exists', '--exit-on-error', '--single-transaction', '--no-owner', '--no-privileges']), '-U', target.username || config.pgDefaultUser, '-d', dbName]
    : isSql
      ? ['-h', target.host, '-p', String(target.port || 5432), '-U', target.username || config.pgDefaultUser, '-d', dbName, '-v', 'ON_ERROR_STOP=1', '--single-transaction']
      : ['-h', target.host, '-p', String(target.port || 5432), '-U', target.username || config.pgDefaultUser, '-d', dbName, '--clean', '--if-exists', '--exit-on-error', '--single-transaction', '--no-owner', '--no-privileges'];
  const executable = target.via_docker_exec && target.container_name ? 'docker' : isSql ? 'psql' : 'pg_restore';
  const child = spawn(executable, baseArgs, { shell: false, stdio: ['pipe', 'ignore', 'pipe'], env: { ...process.env, PGPASSWORD: password } });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr = (stderr + chunk.toString()).slice(-4000); });
  const processDone = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code) => code === 0 ? resolve() : reject(new Error(stderr || `Restore gagal dengan kode ${code}`)));
  });
  const input = fs.createReadStream(source);
  const streamDone = new Promise((resolve, reject) => {
    const output = isGzip ? zlib.createGunzip() : null;
    input.once('error', reject);
    child.stdin.once('error', (err) => { if (err.code !== 'EPIPE') reject(err); });
    if (output) output.once('error', reject);
    (output ? input.pipe(output) : input).pipe(child.stdin).once('finish', resolve);
  });
  await Promise.all([processDone, streamDone]);
  return { restored: true, database: dbName, fileName: path.basename(source) };
}
