import { encryptSecret } from '../security/crypto.js';
import {
  validateHost,
  validatePort,
  validateContainerName,
  validatePgIdentifier,
} from '../security/validators.js';
import {
  inspectPostgresTarget,
  inspectPostgresDatabaseTables,
  executeSafeReadOnlyQuery,
  terminatePostgresSession,
  setPostgresRoleLogin,
  createPostgresBackup,
  verifyBackupArtifact,
  discoverBackupArtifacts,
  copyOrMoveBackup,
  restorePostgresBackup,
} from '../collectors/postgresCollector.js';
import { inspectRedisTarget } from '../collectors/redisCollector.js';
import { discoverDockerPostgresTargets } from '../collectors/dockerCollector.js';
import { appendAuditLog } from '../db/auditLog.js';
import { ApiError, sendJson, readJsonBody, requireAuth, requireRole, requireStepUp } from './httpHelpers.js';

export async function handleDatabaseRoutes(req, res, url, ctx) {
  const { db, config, authService } = ctx;
  const ip = authService.getClientIp(req);

  if (req.method === 'GET' && url.pathname === '/api/databases') {
    requireAuth(ctx);
    const targets = await db.prepare(`
      SELECT id, node_id, name, engine, host, port, db_name, username, container_name,
             ssl_mode, via_docker_exec, status, security_score, last_checked_at, last_error, created_at
      FROM db_targets ORDER BY id ASC
    `).all();
    return sendJson(res, 200, { targets });
  }

  if (req.method === 'POST' && url.pathname === '/api/databases/discover') {
    requireRole(ctx, ['admin', 'operator']);
    const node = await db.prepare('SELECT * FROM server_nodes WHERE is_default = 1 LIMIT 1').get();
    const result = await discoverDockerPostgresTargets(db, config, node);
    if (result.added) {
      await appendAuditLog(db, {
        actorUserId: ctx.auth.userId, actorUsername: ctx.auth.username,
        actorRole: ctx.auth.role, ipAddress: ip,
        action: 'databases.auto_discovery', targetType: 'database', targetId: 'docker',
        details: { added: result.added },
      });
    }
    return sendJson(res, 200, result);
  }

  if (req.method === 'POST' && url.pathname === '/api/databases') {
    requireRole(ctx, ['admin', 'operator']);
    const body = await readJsonBody(req);
    const name = String(body.name || '').trim().slice(0, 64);
    const engine = String(body.engine || 'postgres');
    const host = String(body.host || '').trim();
    const port = Number(body.port || (engine === 'redis' ? 6379 : 5432));
    const dbName = String(body.dbName || 'postgres').trim();
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const containerName = String(body.containerName || '').trim();
    const viaDockerExec = Boolean(body.viaDockerExec);

    if (!name) throw new ApiError(400, 'Nama target database wajib diisi');
    if (!['postgres', 'redis'].includes(engine)) throw new ApiError(400, 'Engine harus postgres atau redis');
    if (!validateHost(host)) throw new ApiError(400, 'Hostname / IP database tidak valid');
    if (!validatePort(port)) throw new ApiError(400, 'Port database tidak valid');
    if (engine === 'postgres' && dbName && !validatePgIdentifier(dbName)) {
      throw new ApiError(400, 'Nama database awal tidak valid');
    }
    if (containerName && !validateContainerName(containerName)) {
      throw new ApiError(400, 'Nama container tidak valid');
    }

    const existing = await db.prepare('SELECT id FROM db_targets WHERE name = ?').get(name);
    if (existing) throw new ApiError(409, 'Nama target database sudah terdaftar');

    const defaultNode = await db.prepare('SELECT id FROM server_nodes WHERE is_default = 1 LIMIT 1').get();
    const passwordEnc = password ? encryptSecret(password, config.masterKey) : '';
    const ins = await db.prepare(`
      INSERT INTO db_targets (
        node_id, name, engine, host, port, db_name, username, password_enc,
        container_name, ssl_mode, via_docker_exec, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      defaultNode?.id || null,
      name,
      engine,
      host,
      port,
      dbName,
      username,
      passwordEnc,
      containerName,
      String(body.sslMode || 'prefer'),
      viaDockerExec ? 1 : 0,
      new Date().toISOString()
    );

    const target = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(ins.lastInsertRowid));
    const inspection = engine === 'postgres'
      ? await inspectPostgresTarget(target, config, db)
      : await inspectRedisTarget(target, config, db);

    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'databases.create',
      targetType: 'database',
      targetId: name,
      details: { engine, host, port },
    });

    return sendJson(res, 201, { id: target.id, inspection });
  }

  const delDbMatch = url.pathname.match(/^\/api\/databases\/(\d+)$/);
  if (req.method === 'DELETE' && delDbMatch) {
    requireRole(ctx, ['admin']);
    const id = Number(delDbMatch[1]);
    const target = await db.prepare('SELECT name FROM db_targets WHERE id = ?').get(id);
    if (!target) throw new ApiError(404, 'Target database tidak ditemukan');
    await db.prepare('DELETE FROM db_targets WHERE id = ?').run(id);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'databases.delete',
      targetType: 'database',
      targetId: target.name,
    });
    return sendJson(res, 200, { deleted: true });
  }

  const inspectMatch = url.pathname.match(/^\/api\/databases\/(\d+)\/inspect$/);
  if (req.method === 'GET' && inspectMatch) {
    requireAuth(ctx);
    const target = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(inspectMatch[1]));
    if (!target) throw new ApiError(404, 'Target database tidak ditemukan');
    const result = target.engine === 'postgres'
      ? await inspectPostgresTarget(target, config, db)
      : await inspectRedisTarget(target, config, db);
    return sendJson(res, 200, { targetId: target.id, engine: target.engine, ...result });
  }

  const tablesMatch = url.pathname.match(/^\/api\/databases\/(\d+)\/tables\/([a-zA-Z0-9_$-]+)$/);
  if (req.method === 'GET' && tablesMatch) {
    requireAuth(ctx);
    const target = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(tablesMatch[1]));
    if (!target || target.engine !== 'postgres') throw new ApiError(404, 'Target PostgreSQL tidak ditemukan');
    const tables = await inspectPostgresDatabaseTables(target, config, tablesMatch[2]);
    return sendJson(res, 200, { dbName: tablesMatch[2], tables });
  }

  const queryMatch = url.pathname.match(/^\/api\/databases\/(\d+)\/query$/);
  if (req.method === 'POST' && queryMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const target = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(queryMatch[1]));
    if (!target || target.engine !== 'postgres') throw new ApiError(404, 'Target PostgreSQL tidak ditemukan');
    const body = await readJsonBody(req);
    const dbName = String(body.dbName || target.db_name || 'postgres').trim();
    const sql = String(body.sql || '');
    const result = await executeSafeReadOnlyQuery(target, config, dbName, sql);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'databases.readonly_query',
      targetType: 'database',
      targetId: `${target.name}/${dbName}`,
      details: { sql: sql.slice(0, 300), rowCount: result.rowCount },
    });
    return sendJson(res, 200, result);
  }

  const termMatch = url.pathname.match(/^\/api\/databases\/(\d+)\/terminate-pid$/);
  if (req.method === 'POST' && termMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const body = await readJsonBody(req);
    await requireStepUp(ctx, body);
    const target = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(termMatch[1]));
    if (!target || target.engine !== 'postgres') throw new ApiError(404, 'Target PostgreSQL tidak ditemukan');
    const result = await terminatePostgresSession(target, config, body.pid);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'databases.terminate_pid',
      targetType: 'database',
      targetId: `${target.name}:pid:${body.pid}`,
      details: result,
    });
    return sendJson(res, 200, result);
  }

  const roleMatch = url.pathname.match(/^\/api\/databases\/(\d+)\/role-login$/);
  if (req.method === 'POST' && roleMatch) {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    await requireStepUp(ctx, body);
    const target = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(roleMatch[1]));
    if (!target || target.engine !== 'postgres') throw new ApiError(404, 'Target PostgreSQL tidak ditemukan');
    const result = await setPostgresRoleLogin(target, config, body.roleName, Boolean(body.allowLogin));
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'databases.role_login_toggle',
      targetType: 'database_role',
      targetId: `${target.name}:${body.roleName}`,
      details: result,
    });
    return sendJson(res, 200, result);
  }

  if (req.method === 'GET' && url.pathname === '/api/backups') {
    requireAuth(ctx);
    await discoverBackupArtifacts(db, config);
    const backups = await db.prepare('SELECT * FROM backups_registry ORDER BY id DESC LIMIT 100').all();
    return sendJson(res, 200, { backups, storageLocation: config.backupRoot });
  }

  const storageMatch = url.pathname.match(/^\/api\/backups\/(\d+)\/storage$/);
  if (req.method === 'POST' && storageMatch) {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    await requireStepUp(ctx, body);
    const backup = await db.prepare('SELECT * FROM backups_registry WHERE id = ?').get(Number(storageMatch[1]));
    if (!backup) throw new ApiError(404, 'File backup tidak ditemukan');
    const result = await copyOrMoveBackup(db, backup, config, body.destinationName, Boolean(body.move));
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId, actorUsername: ctx.auth.username, actorRole: ctx.auth.role,
      ipAddress: ip, action: body.move ? 'backups.moved' : 'backups.copied',
      targetType: 'database_backup', targetId: String(backup.id),
      details: { fileName: result.filePath.split('/').pop(), moved: result.moved },
    });
    return sendJson(res, 200, result);
  }

  const restoreMatch = url.pathname.match(/^\/api\/backups\/(\d+)\/restore$/);
  if (req.method === 'POST' && restoreMatch) {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    await requireStepUp(ctx, body);
    const backup = await db.prepare('SELECT * FROM backups_registry WHERE id = ?').get(Number(restoreMatch[1]));
    if (!backup) throw new ApiError(404, 'File backup tidak ditemukan');
    const target = await db.prepare("SELECT * FROM db_targets WHERE id = ? AND engine = 'postgres'").get(Number(body.targetId));
    if (!target) throw new ApiError(404, 'Target PostgreSQL tujuan tidak ditemukan');
    const dbName = String(body.dbName || '').trim();
    const verification = await verifyBackupArtifact(db, backup.id);
    if (!verification.valid) throw new ApiError(400, 'File backup gagal diverifikasi; restore dibatalkan');
    const safetyBackup = await createPostgresBackup(target, config, db, dbName, ctx.auth.username);
    const result = await restorePostgresBackup(target, config, backup.file_path, dbName);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId, actorUsername: ctx.auth.username, actorRole: ctx.auth.role,
      ipAddress: ip, action: 'backups.restored', targetType: 'database',
      targetId: `${target.name}/${dbName}`,
      details: { backupId: backup.id, safetyBackupId: safetyBackup.id, fileName: backup.file_path.split('/').pop() },
    });
    return sendJson(res, 200, { ...result, safetyBackupId: safetyBackup.id });
  }

  const backupMatch = url.pathname.match(/^\/api\/databases\/(\d+)\/backup$/);
  if (req.method === 'POST' && backupMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const target = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(backupMatch[1]));
    if (!target || target.engine !== 'postgres') throw new ApiError(404, 'Target PostgreSQL tidak ditemukan');
    const body = await readJsonBody(req);
    const dbName = String(body.dbName || target.db_name || 'postgres').trim();
    const backup = await createPostgresBackup(target, config, db, dbName, ctx.auth.username);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'databases.backup_created',
      targetType: 'database',
      targetId: `${target.name}/${dbName}`,
      details: backup,
    });
    return sendJson(res, 201, { backup });
  }

  const verifyMatch = url.pathname.match(/^\/api\/backups\/(\d+)\/verify$/);
  if (req.method === 'POST' && verifyMatch) {
    requireAuth(ctx);
    const result = await verifyBackupArtifact(db, Number(verifyMatch[1]));
    return sendJson(res, 200, result);
  }

  return false;
}
