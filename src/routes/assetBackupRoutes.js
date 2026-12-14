import fs from 'node:fs';
import path from 'node:path';
import {
  discoverAssetSources,
  getAssetsBackupDir,
  getDiskStats,
  startAssetBackupJob,
  getAssetBackupJob,
  listActiveAssetBackupJobs,
  discoverAssetBackups,
  verifyAssetBackup,
  getAssetBackupContents,
  copyOrMoveAssetBackup,
  deleteAssetBackup,
  resolveAssetBackupFile,
  getAssetBackupSchedule,
  saveAssetBackupSchedule,
  runScheduledAssetBackupIfDue,
} from '../services/assetBackupService.js';
import { appendAuditLog } from '../db/auditLog.js';
import { ApiError, sendJson, readJsonBody, requireAuth, requireRole, requireStepUp } from './httpHelpers.js';

export async function handleAssetBackupRoutes(req, res, url, ctx) {
  const { db, config, authService } = ctx;
  const ip = authService.getClientIp(req);

  if (req.method === 'GET' && url.pathname === '/api/asset-sources') {
    requireAuth(ctx);
    const forceRefresh = url.searchParams.get('refresh') === '1';
    const [sources, schedule] = await Promise.all([
      discoverAssetSources(db, config, { forceRefresh }),
      getAssetBackupSchedule(db),
    ]);
    return sendJson(res, 200, {
      sources,
      storageLocation: getAssetsBackupDir(config),
      disk: getDiskStats(config),
      schedule,
    });
  }

  if (req.method === 'GET' && url.pathname === '/api/asset-backups') {
    requireAuth(ctx);
    await discoverAssetBackups(db, config);
    const [backups, schedule] = await Promise.all([
      db.prepare('SELECT * FROM asset_backups ORDER BY id DESC LIMIT 100').all(),
      getAssetBackupSchedule(db),
    ]);
    return sendJson(res, 200, {
      backups,
      activeJobs: listActiveAssetBackupJobs(),
      storageLocation: getAssetsBackupDir(config),
      disk: getDiskStats(config),
      schedule,
    });
  }

  if (req.method === 'POST' && url.pathname === '/api/asset-backups') {
    requireRole(ctx, ['admin', 'operator']);
    const body = await readJsonBody(req);
    const sourceIds = Array.isArray(body.sourceIds) ? body.sourceIds : [];
    const assetFilter = String(body.assetFilter || 'all').trim();
    const bundleMode = String(body.bundleMode || 'combined').trim();
    const overwriteLatest = Boolean(body.overwriteLatest);

    try {
      const { job, completionPromise } = await startAssetBackupJob({
        db,
        config,
        sourceIds,
        assetFilter,
        bundleMode,
        overwriteLatest,
        actorUsername: ctx.auth.username,
        actorUserId: ctx.auth.userId,
        actorRole: ctx.auth.role,
        ipAddress: ip,
      });
      if (body.wait === true) {
        await completionPromise;
      }
      return sendJson(res, body.wait === true ? 201 : 202, { job });
    } catch (err) {
      throw new ApiError(400, err.message);
    }
  }

  if (req.method === 'PUT' && url.pathname === '/api/asset-backups/schedule') {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    await requireStepUp(ctx, body);
    try {
      const schedule = await saveAssetBackupSchedule(db, body);
      await appendAuditLog(db, {
        actorUserId: ctx.auth.userId,
        actorUsername: ctx.auth.username,
        actorRole: ctx.auth.role,
        ipAddress: ip,
        action: 'asset_backups.schedule_updated',
        targetType: 'asset_backup_schedule',
        targetId: 'global',
        details: schedule,
      });
      if (body.runNow === true) {
        const runRes = await runScheduledAssetBackupIfDue(db, config);
        return sendJson(res, 200, { schedule, runRes });
      }
      return sendJson(res, 200, { schedule });
    } catch (err) {
      throw new ApiError(400, err.message);
    }
  }

  const jobMatch = url.pathname.match(/^\/api\/asset-backups\/jobs\/([^/]+)$/);
  if (req.method === 'GET' && jobMatch) {
    requireAuth(ctx);
    const job = getAssetBackupJob(decodeURIComponent(jobMatch[1]));
    if (!job) throw new ApiError(404, 'Status job backup tidak ditemukan');
    return sendJson(res, 200, { job });
  }

  const contentsMatch = url.pathname.match(/^\/api\/asset-backups\/(\d+)\/contents$/);
  if (req.method === 'GET' && contentsMatch) {
    requireAuth(ctx);
    try {
      const limit = Math.min(2000, Math.max(20, Number(url.searchParams.get('limit') || 500)));
      const result = await getAssetBackupContents(db, config, Number(contentsMatch[1]), limit);
      return sendJson(res, 200, result);
    } catch (err) {
      throw new ApiError(err.message.includes('tidak ditemukan') ? 404 : 400, err.message);
    }
  }

  const downloadMatch = url.pathname.match(/^\/api\/asset-backups\/(\d+)\/download$/);
  if (req.method === 'GET' && downloadMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const row = await db.prepare('SELECT * FROM asset_backups WHERE id = ?').get(Number(downloadMatch[1]));
    if (!row) throw new ApiError(404, 'Arsip backup ZIP tidak ditemukan');

    let resolved;
    try {
      resolved = resolveAssetBackupFile(row.file_path, config);
    } catch (err) {
      throw new ApiError(404, err.message);
    }
    const stat = fs.statSync(resolved);
    const asciiName = path.basename(resolved).replace(/[^a-zA-Z0-9._-]/g, '_');
    const utf8Name = encodeURIComponent(path.basename(resolved));

    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'asset_backups.download',
      targetType: 'asset_backup',
      targetId: String(row.id),
      details: { archiveName: row.archive_name, sizeBytes: stat.size },
    });

    res.writeHead(200, {
      'Content-Type': 'application/zip',
      'Content-Length': String(stat.size),
      'Content-Disposition': `attachment; filename="${asciiName}"; filename*=UTF-8''${utf8Name}`,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Cross-Origin-Resource-Policy': 'same-origin',
    });
    const stream = fs.createReadStream(resolved);
    stream.on('error', () => {
      if (!res.writableEnded) res.destroy();
    });
    res.on('close', () => {
      stream.destroy();
    });
    stream.pipe(res);
    return true;
  }

  const verifyMatch = url.pathname.match(/^\/api\/asset-backups\/(\d+)\/verify$/);
  if (req.method === 'POST' && verifyMatch) {
    requireAuth(ctx);
    try {
      const result = await verifyAssetBackup(db, config, Number(verifyMatch[1]));
      return sendJson(res, 200, result);
    } catch (err) {
      throw new ApiError(err.message.includes('tidak ditemukan') ? 404 : 400, err.message);
    }
  }

  const storageMatch = url.pathname.match(/^\/api\/asset-backups\/(\d+)\/storage$/);
  if (req.method === 'POST' && storageMatch) {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    await requireStepUp(ctx, body);
    const row = await db.prepare('SELECT * FROM asset_backups WHERE id = ?').get(Number(storageMatch[1]));
    if (!row) throw new ApiError(404, 'Arsip backup ZIP tidak ditemukan');
    try {
      const result = await copyOrMoveAssetBackup(db, config, row, body.destinationName, Boolean(body.move));
      await appendAuditLog(db, {
        actorUserId: ctx.auth.userId,
        actorUsername: ctx.auth.username,
        actorRole: ctx.auth.role,
        ipAddress: ip,
        action: result.moved ? 'asset_backups.moved' : 'asset_backups.copied',
        targetType: 'asset_backup',
        targetId: String(row.id),
        details: { archiveName: row.archive_name, filePath: result.filePath, moved: result.moved },
      });
      return sendJson(res, 200, result);
    } catch (err) {
      throw new ApiError(400, err.message);
    }
  }

  const deleteMatch = url.pathname.match(/^\/api\/asset-backups\/(\d+)$/);
  if (req.method === 'DELETE' && deleteMatch) {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    await requireStepUp(ctx, body);
    try {
      const result = await deleteAssetBackup(db, config, Number(deleteMatch[1]));
      await appendAuditLog(db, {
        actorUserId: ctx.auth.userId,
        actorUsername: ctx.auth.username,
        actorRole: ctx.auth.role,
        ipAddress: ip,
        action: 'asset_backups.deleted',
        targetType: 'asset_backup',
        targetId: String(result.id),
        details: { archiveName: result.archiveName },
      });
      return sendJson(res, 200, result);
    } catch (err) {
      throw new ApiError(err.message.includes('tidak ditemukan') ? 404 : 400, err.message);
    }
  }

  return false;
}
