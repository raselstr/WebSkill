import { Pool } from 'pg';

class PostgresDatabase {
  constructor(connectionString, schema = '') {
    if (!connectionString) throw new Error('AEGIS_DATABASE_URL wajib diarahkan ke PostgreSQL');
    if (schema && !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(schema)) throw new Error('Nama schema PostgreSQL tidak valid');
    this.connectionString = connectionString;
    this.schema = schema;
    this.closed = false;
    this.pool = new Pool({ connectionString, options: schema ? `-c search_path=${schema}` : undefined, max: 12, idleTimeoutMillis: 30000, connectionTimeoutMillis: 8000 });
  }

  prepare(sql) {
    let index = 0;
    const normalized = sql.replace(/\?/g, () => `$${++index}`);
    return {
      get: async (...params) => (await this.pool.query(normalized, params)).rows[0],
      all: async (...params) => (await this.pool.query(normalized, params)).rows,
      run: async (...params) => {
        const table = normalized.match(/^\s*INSERT\s+INTO\s+([a-z_]+)/i)?.[1]?.toLowerCase();
        const statement = table && table !== 'app_settings' && !/\bRETURNING\b/i.test(normalized)
          ? `${normalized} RETURNING id`
          : normalized;
        const result = await this.pool.query(statement, params);
        return { ...(result.rows[0] || {}), lastInsertRowid: result.rows[0]?.id, changes: result.rowCount || 0 };
      },
    };
  }

  exec(sql) {
    return this.pool.query(sql);
  }

  async transaction(callback) {
    const client = await this.pool.connect();
    const tx = {
      prepare(sql) {
        let index = 0;
        const normalized = sql.replace(/\?/g, () => `$${++index}`);
        return {
          get: async (...params) => (await client.query(normalized, params)).rows[0],
          all: async (...params) => (await client.query(normalized, params)).rows,
          run: async (...params) => {
            const table = normalized.match(/^\s*INSERT\s+INTO\s+([a-z_]+)/i)?.[1]?.toLowerCase();
            const statement = table && table !== 'app_settings' && !/\bRETURNING\b/i.test(normalized)
              ? `${normalized} RETURNING id`
              : normalized;
            const result = await client.query(statement, params);
            return { ...(result.rows[0] || {}), lastInsertRowid: result.rows[0]?.id, changes: result.rowCount || 0 };
          },
        };
      },
    };
    try {
      await client.query('BEGIN');
      const result = await callback(tx);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  close() {
    if (this.closed) return Promise.resolve();
    this.closed = true;
    return this.pool.end();
  }

  async dropSchema() {
    if (!this.schema) return;
    await this.close();
    const admin = new Pool({ connectionString: this.connectionString });
    try {
      await admin.query(`DROP SCHEMA IF EXISTS "${this.schema}" CASCADE`);
    } finally {
      await admin.end();
    }
  }
}

const DEFAULT_PLAYBOOKS = [
  {
    code: 'auto_block_sqli_lfi',
    name: 'Auto-Blokir IP Penyerang Web (SQLi / LFI / .env Probe)',
    description: 'Memblokir otomatis IP penyerang ke Firewall (UFW) dan Nginx deny list jika terdeteksi >= threshold percobaan serangan aplikasi web dalam jendela waktu.',
    trigger_category: 'intrusion',
    min_severity: 'high',
    threshold_count: 5,
    window_sec: 120,
    action_type: 'BLOCK_IP_FIREWALL',
    enabled: 0,
    dry_run: 1,
    cooldown_sec: 300,
  },
  {
    code: 'auto_terminate_db_exfil',
    name: 'Auto-Putus Sesi Eksfiltrasi Database (COPY / pg_dump Asing)',
    description: 'Menghentikan sesi PostgreSQL yang menjalankan COPY TO PROGRAM, pg_dump, atau dump massal dari IP tidak dikenal serta memicu emergency backup.',
    trigger_category: 'db_theft',
    min_severity: 'critical',
    threshold_count: 1,
    window_sec: 60,
    action_type: 'TERMINATE_DB_SESSION',
    enabled: 0,
    dry_run: 1,
    cooldown_sec: 180,
  },
  {
    code: 'auto_restart_unhealthy_container',
    name: 'Auto-Restart Container Docker Crash / Unhealthy',
    description: 'Melakukan restart aman pada container aplikasi web yang berstatus exited/unhealthy atau mengalami 502 Bad Gateway berulang.',
    trigger_category: 'container_failure',
    min_severity: 'high',
    threshold_count: 2,
    window_sec: 180,
    action_type: 'RESTART_CONTAINER',
    enabled: 0,
    dry_run: 1,
    cooldown_sec: 300,
  },
  {
    code: 'auto_harden_nginx_headers',
    name: 'Terapkan Proteksi Nginx Security Headers & Anti-Probe',
    description: 'Menulis konfigurasi snippet Nginx untuk memblokir akses .env/.git/backup dan menambahkan HSTS, X-Frame-Options, nosniff, dan rate-limit.',
    trigger_category: 'nginx_misconfig',
    min_severity: 'medium',
    threshold_count: 1,
    window_sec: 300,
    action_type: 'APPLY_NGINX_HARDENING',
    enabled: 0,
    dry_run: 1,
    cooldown_sec: 600,
  },
];

export async function initDatabase(config, { seedDefaults = true } = {}) {
  if (config.databaseSchema) {
    if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(config.databaseSchema)) throw new Error('Nama schema PostgreSQL tidak valid');
    const admin = new Pool({ connectionString: config.databaseUrl });
    try {
      await admin.query(`CREATE SCHEMA IF NOT EXISTS "${config.databaseSchema}"`);
    } finally {
      await admin.end();
    }
  }
  const db = new PostgresDatabase(config.databaseUrl, config.databaseSchema);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'auditor')),
      totp_secret_enc TEXT DEFAULT '',
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      recovery_codes_hash TEXT DEFAULT '',
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT DEFAULT NULL,
      created_at TEXT NOT NULL,
      last_login_at TEXT DEFAULT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      csrf_secret TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      user_agent TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS server_nodes (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      mode TEXT NOT NULL CHECK (mode IN ('local', 'ssh')),
      host TEXT NOT NULL,
      ssh_port INTEGER NOT NULL DEFAULT 22,
      ssh_user TEXT DEFAULT '',
      ssh_key_path TEXT DEFAULT '',
      ssh_password_enc TEXT DEFAULT '',
      docker_socket_path TEXT DEFAULT '/var/run/docker.sock',
      npm_data_dir TEXT DEFAULT '',
      nginx_log_dir TEXT DEFAULT '',
      backup_root TEXT DEFAULT '',
      apps_root TEXT DEFAULT '',
      is_default INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'unknown',
      last_check_at TEXT DEFAULT NULL,
      last_error TEXT DEFAULT '',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS websites (
      id SERIAL PRIMARY KEY,
      node_id INTEGER REFERENCES server_nodes(id) ON DELETE SET NULL,
      name TEXT NOT NULL,
      url TEXT NOT NULL UNIQUE,
      domain TEXT NOT NULL,
      container_name TEXT DEFAULT '',
      npm_proxy_id INTEGER DEFAULT NULL,
      app_type TEXT NOT NULL DEFAULT 'web',
      check_interval_sec INTEGER NOT NULL DEFAULT 30,
      enabled INTEGER NOT NULL DEFAULT 1,
      maintenance_mode INTEGER NOT NULL DEFAULT 0,
      last_status TEXT NOT NULL DEFAULT 'pending',
      last_http_code INTEGER DEFAULT NULL,
      last_latency_ms INTEGER DEFAULT NULL,
      ssl_expires_at TEXT DEFAULT NULL,
      ssl_issuer TEXT DEFAULT '',
      security_headers_score INTEGER DEFAULT 0,
      headers_detail_json TEXT DEFAULT '{}',
      last_error TEXT DEFAULT '',
      last_checked_at TEXT DEFAULT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS website_checks (
      id SERIAL PRIMARY KEY,
      website_id INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
      checked_at TEXT NOT NULL,
      ok INTEGER NOT NULL,
      http_code INTEGER DEFAULT NULL,
      latency_ms INTEGER DEFAULT NULL,
      tls_days_left INTEGER DEFAULT NULL,
      error_message TEXT DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_website_checks_site_time ON website_checks(website_id, checked_at DESC);

    CREATE TABLE IF NOT EXISTS monitor_runs (
      id SERIAL PRIMARY KEY,
      started_at TEXT NOT NULL,
      finished_at TEXT NOT NULL,
      status TEXT NOT NULL,
      summary_json TEXT NOT NULL DEFAULT '{}',
      error_text TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_monitor_runs_time ON monitor_runs(finished_at DESC);

    CREATE TABLE IF NOT EXISTS access_events (
      id SERIAL PRIMARY KEY,
      event_hash TEXT NOT NULL UNIQUE,
      visitor_key TEXT NOT NULL,
      source TEXT NOT NULL,
      asset_name TEXT NOT NULL DEFAULT '',
      client_ip TEXT NOT NULL,
      username TEXT DEFAULT NULL,
      method TEXT NOT NULL DEFAULT 'GET',
      path TEXT NOT NULL,
      http_status INTEGER DEFAULT NULL,
      referer TEXT NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT '',
      country TEXT NOT NULL DEFAULT '',
      region TEXT NOT NULL DEFAULT '',
      city TEXT NOT NULL DEFAULT '',
      latitude REAL DEFAULT NULL,
      longitude REAL DEFAULT NULL,
      accessed_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_access_events_time ON access_events(accessed_at DESC);
    CREATE INDEX IF NOT EXISTS idx_access_events_ip_time ON access_events(client_ip, accessed_at DESC);
    CREATE INDEX IF NOT EXISTS idx_access_events_visitor_time ON access_events(visitor_key, accessed_at DESC);

    CREATE TABLE IF NOT EXISTS db_targets (
      id SERIAL PRIMARY KEY,
      node_id INTEGER REFERENCES server_nodes(id) ON DELETE SET NULL,
      name TEXT NOT NULL UNIQUE,
      engine TEXT NOT NULL CHECK (engine IN ('postgres', 'redis')),
      host TEXT NOT NULL,
      port INTEGER NOT NULL,
      db_name TEXT DEFAULT 'postgres',
      username TEXT DEFAULT '',
      password_enc TEXT DEFAULT '',
      container_name TEXT DEFAULT '',
      ssl_mode TEXT NOT NULL DEFAULT 'prefer',
      via_docker_exec INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pending',
      security_score INTEGER DEFAULT 0,
      last_checked_at TEXT DEFAULT NULL,
      last_error TEXT DEFAULT '',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS db_telemetry_snapshots (
      id SERIAL PRIMARY KEY,
      db_target_id INTEGER NOT NULL REFERENCES db_targets(id) ON DELETE CASCADE,
      captured_at TEXT NOT NULL,
      tup_fetched INTEGER NOT NULL DEFAULT 0,
      tup_returned INTEGER NOT NULL DEFAULT 0,
      xact_commit INTEGER NOT NULL DEFAULT 0,
      connections_count INTEGER NOT NULL DEFAULT 0,
      db_size_bytes INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS alerts (
      id SERIAL PRIMARY KEY,
      dedupe_key TEXT NOT NULL UNIQUE,
      source TEXT NOT NULL,
      asset_type TEXT NOT NULL,
      asset_name TEXT NOT NULL,
      severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
      category TEXT NOT NULL,
      title TEXT NOT NULL,
      summary TEXT NOT NULL,
      technical_evidence_json TEXT NOT NULL DEFAULT '{}',
      impact_description TEXT NOT NULL DEFAULT '',
      manual_steps_json TEXT NOT NULL DEFAULT '[]',
      auto_actions_json TEXT NOT NULL DEFAULT '[]',
      status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'mitigated', 'resolved')),
      is_simulation INTEGER NOT NULL DEFAULT 0,
      occurrence_count INTEGER NOT NULL DEFAULT 1,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      resolved_at TEXT DEFAULT NULL,
      resolved_by TEXT DEFAULT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_status_sev ON alerts(status, severity, last_seen_at DESC);

    CREATE TABLE IF NOT EXISTS blocked_ips (
      id SERIAL PRIMARY KEY,
      ip_address TEXT NOT NULL,
      reason TEXT NOT NULL,
      source_alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
      scope TEXT NOT NULL DEFAULT 'firewall_and_nginx',
      active INTEGER NOT NULL DEFAULT 1,
      expires_at TEXT DEFAULT NULL,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      unblocked_at TEXT DEFAULT NULL,
      unblocked_by TEXT DEFAULT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_blocked_ips_active ON blocked_ips(ip_address, active);

    CREATE TABLE IF NOT EXISTS playbooks (
      id SERIAL PRIMARY KEY,
      code TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      trigger_category TEXT NOT NULL,
      min_severity TEXT NOT NULL,
      threshold_count INTEGER NOT NULL DEFAULT 1,
      window_sec INTEGER NOT NULL DEFAULT 120,
      action_type TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0,
      dry_run INTEGER NOT NULL DEFAULT 1,
      cooldown_sec INTEGER NOT NULL DEFAULT 300,
      last_triggered_at TEXT DEFAULT NULL
    );

    CREATE TABLE IF NOT EXISTS remediation_runs (
      id SERIAL PRIMARY KEY,
      alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
      playbook_id INTEGER REFERENCES playbooks(id) ON DELETE SET NULL,
      action_type TEXT NOT NULL,
      target TEXT NOT NULL,
      mode TEXT NOT NULL,
      dry_run INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL,
      command_preview TEXT NOT NULL DEFAULT '',
      output_text TEXT NOT NULL DEFAULT '',
      rollback_action TEXT DEFAULT '',
      executed_by TEXT NOT NULL,
      executed_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id SERIAL PRIMARY KEY,
      seq INTEGER NOT NULL UNIQUE,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      actor_user_id INTEGER DEFAULT NULL,
      actor_username TEXT NOT NULL,
      actor_role TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      action TEXT NOT NULL,
      target_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      status TEXT NOT NULL,
      details_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS backups_registry (
      id SERIAL PRIMARY KEY,
      db_target_id INTEGER REFERENCES db_targets(id) ON DELETE SET NULL,
      db_name TEXT NOT NULL,
      file_path TEXT NOT NULL,
      size_bytes INTEGER NOT NULL DEFAULT 0,
      sha256_hash TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'created',
      verified_at TEXT DEFAULT NULL,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS asset_backups (
      id SERIAL PRIMARY KEY,
      archive_name TEXT NOT NULL,
      scope TEXT NOT NULL DEFAULT 'selected',
      asset_filter TEXT NOT NULL DEFAULT 'all',
      sources_json TEXT NOT NULL DEFAULT '[]',
      file_path TEXT NOT NULL UNIQUE,
      file_count INTEGER NOT NULL DEFAULT 0,
      size_bytes BIGINT NOT NULL DEFAULT 0,
      sha256_hash TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'running',
      error_text TEXT NOT NULL DEFAULT '',
      verified_at TEXT DEFAULT NULL,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_asset_backups_created ON asset_backups(created_at DESC);

    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  if (!seedDefaults) return db;

  const now = new Date().toISOString();

  // Seed default Local Server node if none exist
  const nodeCount = Number((await db.prepare('SELECT COUNT(*) AS c FROM server_nodes').get()).c || 0);
  if (nodeCount === 0) {
    await db.prepare(`
      INSERT INTO server_nodes (
        name, mode, host, ssh_port, ssh_user, docker_socket_path,
        npm_data_dir, nginx_log_dir, backup_root, apps_root,
        is_default, status, created_at
      ) VALUES (?, 'local', 'localhost', 22, '', ?, ?, ?, ?, ?, 1, 'ready', ?)
    `).run(
      'Local Server Node',
      config.dockerSocketPath,
      config.npmDataDir,
      config.nginxLogDir,
      config.backupRoot,
      config.appsScanRoot,
      now
    );
  }

  // Seed default playbooks
  const insertPlaybook = db.prepare(`
    INSERT INTO playbooks (
      code, name, description, trigger_category, min_severity,
      threshold_count, window_sec, action_type, enabled, dry_run, cooldown_sec
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (code) DO NOTHING
  `);
  for (const pb of DEFAULT_PLAYBOOKS) {
    await insertPlaybook.run(
      pb.code,
      pb.name,
      pb.description,
      pb.trigger_category,
      pb.min_severity,
      pb.threshold_count,
      pb.window_sec,
      pb.action_type,
      pb.enabled,
      pb.dry_run,
      pb.cooldown_sec
    );
  }

  // Seed default allowlist & engine settings
  const insertSetting = db.prepare(`INSERT INTO app_settings (key, value_json, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) DO NOTHING`);
  await insertSetting.run('ip_allowlist', JSON.stringify(['127.0.0.1', '::1']), now);
  await insertSetting.run('auto_remediate_global', JSON.stringify({ enabled: config.autoRemediateEnabled }), now);
  await insertSetting.run('asset_backup_schedule', JSON.stringify({
    enabled: false,
    intervalHours: 24,
    assetFilter: 'all',
    bundleMode: 'combined',
    sourceIds: [],
    includeLarge: false,
    overwriteLatest: true,
    retentionCount: 1,
    mirrorSubdir: '',
    lastRunAt: null,
  }), now);

  return db;
}
