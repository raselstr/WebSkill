import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createConfig } from '../src/config.js';
import { initDatabase } from '../src/db/database.js';

const config = createConfig();
const sqlitePath = config.dbPath;
if (!fs.existsSync(sqlitePath)) {
  const db = await initDatabase(config);
  await db.close();
  console.log('SQLite lama tidak ditemukan; PostgreSQL disiapkan dengan data awal kosong.');
  process.exit(0);
}

const sqlite = new DatabaseSync(sqlitePath, { readOnly: true });
const tableOrder = [
  'users', 'server_nodes', 'sessions', 'websites', 'website_checks', 'db_targets',
  'db_telemetry_snapshots', 'alerts', 'blocked_ips', 'playbooks', 'remediation_runs',
  'audit_logs', 'backups_registry', 'app_settings',
];
const available = new Set(sqlite.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((row) => row.name));
const sourceTables = tableOrder.filter((name) => available.has(name));

if (sourceTables.length === 0) {
  sqlite.close();
  const db = await initDatabase(config);
  await db.close();
  console.log('SQLite lama tidak berisi tabel AegisWeb; PostgreSQL disiapkan dengan data awal kosong.');
  process.exit(0);
}

const db = await initDatabase(config, { seedDefaults: false });
let copied = 0;
try {
  for (const table of sourceTables) {
    const rows = sqlite.prepare(`SELECT * FROM "${table}"`).all();
    if (rows.length === 0) continue;
    await db.transaction(async (tx) => {
      for (const row of rows) {
        const columns = Object.keys(row);
        const quotedColumns = columns.map((name) => `"${name}"`).join(', ');
        const placeholders = columns.map(() => '?').join(', ');
        await tx.prepare(`INSERT INTO "${table}" (${quotedColumns}) VALUES (${placeholders}) ON CONFLICT DO NOTHING`).run(...columns.map((name) => row[name]));
        copied += 1;
      }
    });
    if (table !== 'app_settings') {
      await db.exec(`SELECT setval(pg_get_serial_sequence('${table}', 'id'), COALESCE(MAX(id), 1), COUNT(*) > 0) FROM "${table}"`);
    }
  }
  sqlite.close();
  await db.close();
  console.log(`Migrasi selesai: ${copied} baris dari ${sourceTables.length} tabel disalin ke PostgreSQL.`);
  console.log(`Database SQLite lama tetap disimpan sebagai cadangan: ${sqlitePath}`);
} catch (err) {
  sqlite.close();
  await db.close();
  console.error(`Migrasi SQLite ke PostgreSQL gagal: ${err.message}`);
  process.exitCode = 1;
}
