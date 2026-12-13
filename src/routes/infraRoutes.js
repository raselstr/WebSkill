import { collectDockerInventory, controlDockerContainer, getDockerContainerLogs } from '../collectors/dockerCollector.js';
import { scanApplications } from '../collectors/appScanner.js';
import { collectHostMetrics } from '../collectors/hostCollector.js';
import { runNodeCommand } from '../services/sshExecutor.js';
import { validateHost, validatePort, validateContainerName } from '../security/validators.js';
import { appendAuditLog } from '../db/auditLog.js';
import { ApiError, sendJson, readJsonBody, requireAuth, requireRole, requireStepUp } from './httpHelpers.js';

export async function handleInfraRoutes(req, res, url, ctx) {
  const { db, config, authService } = ctx;
  const ip = authService.getClientIp(req);
  const defaultNode = await db.prepare('SELECT * FROM server_nodes WHERE is_default = 1 LIMIT 1').get();

  if (req.method === 'GET' && url.pathname === '/api/docker/containers') {
    requireAuth(ctx);
    const inv = await collectDockerInventory(defaultNode, db);
    return sendJson(res, 200, inv);
  }

  const dockerActionMatch = url.pathname.match(/^\/api\/docker\/containers\/([^/]+)\/action$/);
  if (req.method === 'POST' && dockerActionMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const containerName = decodeURIComponent(dockerActionMatch[1]);
    if (!validateContainerName(containerName)) throw new ApiError(400, 'Nama container tidak valid');
    const body = await readJsonBody(req);
    const action = String(body.action || '');
    if (!['start', 'stop', 'restart'].includes(action)) throw new ApiError(400, 'Aksi container tidak dikenal');
    if (['stop', 'restart'].includes(action)) {
      if (/^(aegisweb|aegisweb-local)$/i.test(containerName)) {
        throw new ApiError(400, 'Container AegisWeb tidak dapat dihentikan dari dashboard yang sedang berjalan. Gunakan terminal pada host.');
      }
      await requireStepUp(ctx, body);
    }
    const result = await controlDockerContainer(defaultNode, containerName, action);
    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: `docker.${action}`,
      targetType: 'container',
      targetId: containerName,
      details: result,
    });
    return sendJson(res, 200, result);
  }

  const dockerLogsMatch = url.pathname.match(/^\/api\/docker\/containers\/([^/]+)\/logs$/);
  if (req.method === 'GET' && dockerLogsMatch) {
    requireAuth(ctx);
    const containerName = decodeURIComponent(dockerLogsMatch[1]);
    if (!validateContainerName(containerName)) throw new ApiError(400, 'Nama container tidak valid');
    const tail = Number(url.searchParams.get('tail') || 150);
    const logs = await getDockerContainerLogs(defaultNode, containerName, tail);
    return sendJson(res, 200, { containerName, logs });
  }

  if (req.method === 'GET' && url.pathname === '/api/apps/scan') {
    requireAuth(ctx);
    const root = defaultNode?.apps_root || config.appsScanRoot;
    const scan = await scanApplications(root, db);
    return sendJson(res, 200, scan);
  }

  if (req.method === 'GET' && url.pathname === '/api/host/metrics') {
    requireAuth(ctx);
    const metrics = await collectHostMetrics(defaultNode, db);
    return sendJson(res, 200, metrics);
  }

  // Server Nodes (Local or Remote SSH)
  if (req.method === 'GET' && url.pathname === '/api/nodes') {
    requireAuth(ctx);
    const nodes = await db.prepare(`
      SELECT id, name, mode, host, ssh_port, ssh_user, ssh_key_path,
             docker_socket_path, npm_data_dir, nginx_log_dir, backup_root, apps_root,
             is_default, status, last_check_at, last_error, created_at
      FROM server_nodes ORDER BY is_default DESC, id ASC
    `).all();
    return sendJson(res, 200, { nodes });
  }

  if (req.method === 'POST' && url.pathname === '/api/nodes') {
    requireRole(ctx, ['admin']);
    const body = await readJsonBody(req);
    const name = String(body.name || '').trim().slice(0, 64);
    const mode = body.mode === 'ssh' ? 'ssh' : 'local';
    const host = String(body.host || 'localhost').trim();
    const sshPort = Number(body.sshPort || 22);
    const sshUser = String(body.sshUser || '').trim();
    const sshKeyPath = String(body.sshKeyPath || '').trim();
    const makeDefault = Boolean(body.isDefault);

    if (!name) throw new ApiError(400, 'Nama node wajib diisi');
    if (!validateHost(host)) throw new ApiError(400, 'Host / IP tidak valid');
    if (!validatePort(sshPort)) throw new ApiError(400, 'Port SSH tidak valid');
    if (sshKeyPath && sshKeyPath.includes('..')) throw new ApiError(400, 'Path SSH key tidak valid');

    if (makeDefault) {
      await db.prepare('UPDATE server_nodes SET is_default = 0').run();
    }

    const ins = await db.prepare(`
      INSERT INTO server_nodes (
        name, mode, host, ssh_port, ssh_user, ssh_key_path,
        docker_socket_path, npm_data_dir, nginx_log_dir, backup_root, apps_root,
        is_default, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unknown', ?)
    `).run(
      name,
      mode,
      host,
      sshPort,
      sshUser,
      sshKeyPath,
      String(body.dockerSocketPath || config.dockerSocketPath),
      String(body.npmDataDir || config.npmDataDir),
      String(body.nginxLogDir || config.nginxLogDir),
      String(body.backupRoot || config.backupRoot),
      String(body.appsRoot || config.appsScanRoot),
      makeDefault ? 1 : 0,
      new Date().toISOString()
    );

    await appendAuditLog(db, {
      actorUserId: ctx.auth.userId,
      actorUsername: ctx.auth.username,
      actorRole: ctx.auth.role,
      ipAddress: ip,
      action: 'nodes.create',
      targetType: 'server_node',
      targetId: name,
      details: { mode, host, sshPort },
    });
    return sendJson(res, 201, { id: Number(ins.lastInsertRowid) });
  }

  const nodeDefaultMatch = url.pathname.match(/^\/api\/nodes\/(\d+)\/activate$/);
  if (req.method === 'POST' && nodeDefaultMatch) {
    requireRole(ctx, ['admin']);
    const id = Number(nodeDefaultMatch[1]);
    const node = await db.prepare('SELECT * FROM server_nodes WHERE id = ?').get(id);
    if (!node) throw new ApiError(404, 'Server node tidak ditemukan');
    await db.prepare('UPDATE server_nodes SET is_default = 0').run();
    await db.prepare('UPDATE server_nodes SET is_default = 1 WHERE id = ?').run(id);
    return sendJson(res, 200, { activeNodeId: id });
  }

  const nodeTestMatch = url.pathname.match(/^\/api\/nodes\/(\d+)\/test$/);
  if (req.method === 'POST' && nodeTestMatch) {
    requireRole(ctx, ['admin', 'operator']);
    const id = Number(nodeTestMatch[1]);
    const node = await db.prepare('SELECT * FROM server_nodes WHERE id = ?').get(id);
    if (!node) throw new ApiError(404, 'Server node tidak ditemukan');
    const resCmd = await runNodeCommand(node, 'uname', ['-a']);
    const now = new Date().toISOString();
    await db.prepare('UPDATE server_nodes SET status = ?, last_check_at = ?, last_error = ? WHERE id = ?')
      .run(resCmd.ok ? 'ready' : 'unreachable', now, resCmd.ok ? '' : resCmd.stderr, id);
    return sendJson(res, 200, { ok: resCmd.ok, output: resCmd.stdout.trim(), error: resCmd.stderr });
  }

  return false;
}
