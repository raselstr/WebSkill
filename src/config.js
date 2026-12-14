import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');

function loadDotEnv(envPath) {
  if (!fs.existsSync(envPath)) return;
  const raw = fs.readFileSync(envPath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

loadDotEnv(path.join(ROOT_DIR, '.env'));

function resolvePath(val, fallbackRelative) {
  const raw = val && val.trim() ? val.trim() : fallbackRelative;
  return path.isAbsolute(raw) ? raw : path.resolve(ROOT_DIR, raw);
}

function loadOrCreateMasterKey(dbPath) {
  const envKey = (process.env.AEGIS_MASTER_KEY || '').trim();
  if (envKey) {
    if (!/^[0-9a-fA-F]{64}$/.test(envKey)) {
      throw new Error('AEGIS_MASTER_KEY must be exactly 64 hexadecimal characters (32 bytes)');
    }
    return Buffer.from(envKey, 'hex');
  }

  const dataDir = path.dirname(dbPath);
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const keyFile = path.join(dataDir, '.aegis_master.key');
  if (fs.existsSync(keyFile)) {
    const hex = fs.readFileSync(keyFile, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
  }
  const generated = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, generated.toString('hex') + '\n', { mode: 0o600, flag: 'w' });
  try {
    fs.chmodSync(keyFile, 0o600);
  } catch {
    // Best effort on filesystems without POSIX chmod
  }
  return generated;
}

export function createConfig(overrides = {}) {
  const dbPath = resolvePath(overrides.dbPath || process.env.AEGIS_DB_PATH, './data/aegisweb.sqlite');
  const masterKey = overrides.masterKey || loadOrCreateMasterKey(dbPath);
  const configuredBackupRoot = resolvePath(overrides.backupRoot || process.env.BACKUP_ROOT, './data/backups');
  const hostBackupsRoot = path.resolve(ROOT_DIR, '../../../backups');
  const backupRoot = !overrides.backupRoot && configuredBackupRoot === '/srv/backups' &&
    (process.env.NODE_ENV === 'development' || !fs.existsSync('/.dockerenv')) &&
    !fs.existsSync(configuredBackupRoot) && fs.existsSync(hostBackupsRoot)
    ? hostBackupsRoot
    : configuredBackupRoot;
  const rawAssetBackupRoot = overrides.assetBackupRoot || (overrides.backupRoot ? '' : (process.env.ASSET_BACKUP_ROOT || ''));
  const assetBackupRoot = rawAssetBackupRoot
    ? resolvePath(rawAssetBackupRoot, './data/backups/assets')
    : path.join(backupRoot, 'assets');

  return {
    port: Number(overrides.port ?? process.env.PORT ?? 8443),
    host: overrides.host || process.env.HOST || '0.0.0.0',
    nodeEnv: overrides.nodeEnv || process.env.NODE_ENV || 'production',
    dbPath,
    databaseUrl: overrides.databaseUrl || process.env.AEGIS_DATABASE_URL || process.env.DATABASE_URL || '',
    databaseSchema: overrides.databaseSchema || process.env.AEGIS_DATABASE_SCHEMA || '',
    geoIpDbPath: resolvePath(overrides.geoIpDbPath || process.env.GEOIP_CITY_DB_PATH, './data/dbip-city-lite.mmdb'),
    masterKey,
    cookieSecure: String(overrides.cookieSecure ?? process.env.COOKIE_SECURE ?? 'false').toLowerCase() === 'true',
    trustProxy: String(overrides.trustProxy ?? process.env.TRUST_PROXY ?? 'true').toLowerCase() === 'true',
    sessionTtlMinutes: Math.max(15, Number(overrides.sessionTtlMinutes ?? process.env.SESSION_TTL_MINUTES ?? 480)),
    adminBootstrapUsername: (overrides.adminBootstrapUsername ?? process.env.AEGIS_ADMIN_USERNAME ?? '').trim(),
    adminBootstrapPassword: overrides.adminBootstrapPassword ?? process.env.AEGIS_ADMIN_PASSWORD ?? '',
    dockerSocketPath: overrides.dockerSocketPath || process.env.DOCKER_SOCKET_PATH || '/var/run/docker.sock',
    npmDataDir: overrides.npmDataDir || process.env.NPM_DATA_DIR || '/srv/docker/infra/npm/data',
    npmContainerName: overrides.npmContainerName || process.env.NPM_CONTAINER_NAME || 'npm',
    nginxLogDir: overrides.nginxLogDir || process.env.NGINX_LOG_DIR || '/var/log/nginx',
    nginxConfDir: overrides.nginxConfDir || process.env.NGINX_CONF_DIR || '/etc/nginx',
    backupRoot,
    assetBackupRoot,
    appsScanRoot: overrides.appsScanRoot || process.env.APPS_SCAN_ROOT || '/srv/docker/apps',
    pgDefaultHost: process.env.PG_DEFAULT_HOST || 'postgres',
    pgDefaultPort: Number(process.env.PG_DEFAULT_PORT || 5432),
    pgDefaultUser: process.env.PG_DEFAULT_USER || 'raselstr',
    pgDefaultPassword: process.env.PG_DEFAULT_PASSWORD || '',
    pgDefaultContainer: process.env.PG_DEFAULT_CONTAINER || 'postgres',
    redisDefaultHost: process.env.REDIS_DEFAULT_HOST || 'redis',
    redisDefaultPort: Number(process.env.REDIS_DEFAULT_PORT || 6379),
    redisDefaultPassword: process.env.REDIS_DEFAULT_PASSWORD || '',
    probeIntervalSec: Math.max(10, Number(overrides.probeIntervalSec ?? process.env.PROBE_INTERVAL_SEC ?? 30)),
    logScanIntervalSec: Math.max(10, Number(overrides.logScanIntervalSec ?? process.env.LOG_SCAN_INTERVAL_SEC ?? 20)),
    dbGuardIntervalSec: Math.max(10, Number(overrides.dbGuardIntervalSec ?? process.env.DB_GUARD_INTERVAL_SEC ?? 25)),
    autoRemediateEnabled: String(overrides.autoRemediateEnabled ?? process.env.AUTO_REMEDIATE_ENABLED ?? 'false').toLowerCase() === 'true',
    disableBackgroundLoop: Boolean(overrides.disableBackgroundLoop),
    disableDockerAssetDiscovery: Boolean(overrides.disableDockerAssetDiscovery),
    customAssetSources: Array.isArray(overrides.customAssetSources) ? overrides.customAssetSources : null,
  };
}
