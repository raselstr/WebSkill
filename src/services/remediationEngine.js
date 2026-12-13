import fs from 'node:fs';
import path from 'node:path';
import {
  isValidIp,
  isValidIpOrCidr,
  isProtectedIp,
  validateContainerName,
  validatePgIdentifier,
  parseSafeJson,
  sanitizeLogText,
} from '../security/validators.js';
import { appendAuditLog } from '../db/auditLog.js';
import { runLocalCommand, runNodeCommand } from './sshExecutor.js';
import { controlDockerContainer } from '../collectors/dockerCollector.js';
import { generateNginxSecuritySnippet } from '../collectors/nginxCollector.js';
import { probeWebsite } from './httpMonitor.js';
import {
  terminatePostgresSession,
  setPostgresRoleLogin,
  createPostgresBackup,
} from '../collectors/postgresCollector.js';

const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

export async function getIpAllowlist(db) {
  const row = await db.prepare("SELECT value_json FROM app_settings WHERE key = 'ip_allowlist'").get();
  const parsed = parseSafeJson(row?.value_json, ['127.0.0.1', '::1']);
  return Array.isArray(parsed) ? parsed : ['127.0.0.1', '::1'];
}

export async function executeRemediationAction({
  db,
  config,
  actionType,
  target,
  alertId = null,
  playbookId = null,
  mode = 'manual_trigger',
  dryRun = false,
  actorUsername = 'system',
  actorRole = 'admin',
  actorUserId = null,
  actorIp = '127.0.0.1',
}) {
  const alert = alertId ? await db.prepare('SELECT * FROM alerts WHERE id = ?').get(alertId) : null;
  const isSimulation = Boolean(alert?.is_simulation);
  const effectiveDryRun = Boolean(dryRun || isSimulation);
  const node = await db.prepare('SELECT * FROM server_nodes WHERE is_default = 1 LIMIT 1').get();

  let commandPreview = '';
  let outputText = '';
  let status = 'success';
  let rollbackAction = '';

  try {
    switch (actionType) {
      case 'BLOCK_IP_FIREWALL': {
        const ip = String(target || '').trim();
        if (!isValidIpOrCidr(ip)) throw new Error('Alamat IP atau CIDR tidak valid');
        const allowlist = await getIpAllowlist(db);
        if (isProtectedIp(ip) || allowlist.includes(ip) || (actorIp && ip === actorIp)) {
          throw new Error(`IP ${ip} adalah alamat terlindungi, ada di allowlist, atau merupakan IP sesi Anda`);
        }
        commandPreview = `sudo ufw insert 1 deny from ${ip} comment "AegisWeb" && update aegis-blocklist.conf && nginx -s reload`;
        rollbackAction = `UNBLOCK_IP:${ip}`;

        if (!effectiveDryRun) {
          const statusRes = await runNodeCommand(node, 'ufw', ['status']);
          if (!statusRes.ok || !/^Status:\s+active/im.test(statusRes.stdout)) {
            throw new Error('UFW tidak aktif atau tidak dapat diakses pada node ini; tidak ada perubahan firewall yang diterapkan');
          }
          const ufwRes = await runNodeCommand(node, 'ufw', ['insert', '1', 'deny', 'from', ip, 'comment', 'AegisWeb']);
          if (!ufwRes.ok) throw new Error(`Gagal menerapkan aturan firewall: ${ufwRes.stderr || 'izin UFW tidak tersedia'}`);
          await db.prepare(`
            INSERT INTO blocked_ips (ip_address, reason, source_alert_id, scope, active, created_by, created_at)
            VALUES (?, ?, ?, 'firewall_and_nginx', 1, ?, ?)
          `).run(ip, alert?.title || 'Diblokir via AegisWeb Remediation', alertId, actorUsername, new Date().toISOString());
          const nginxSync = await syncNginxBlocklist(db, node, config);
          outputText = [
            'UFW: aturan deny berhasil diterapkan.',
            `Nginx Blocklist: ${nginxSync}`,
          ].join('\n');
        } else {
          outputText = isSimulation
            ? `[SIMULASI] IP ${ip} disimulasikan terblokir tanpa mengubah firewall host.`
            : `[DRY-RUN] Akan menjalankan: ${commandPreview}`;
        }
        break;
      }

      case 'BLOCK_IP_NPM': {
        const ip = String(target || '').trim();
        if (!isValidIpOrCidr(ip)) throw new Error('Alamat IP atau CIDR tidak valid');
        const allowlist = await getIpAllowlist(db);
        if (isProtectedIp(ip) || allowlist.includes(ip) || (actorIp && ip === actorIp)) {
          throw new Error(`IP ${ip} adalah alamat terlindungi, ada di allowlist, atau merupakan IP sesi Anda`);
        }
        commandPreview = `Tambahkan deny ${ip} ke NPM server_proxy.conf, uji konfigurasi, lalu reload Nginx`;
        rollbackAction = `UNBLOCK_IP_NPM:${ip}`;

        if (!effectiveDryRun) {
          const existing = await db.prepare('SELECT id FROM blocked_ips WHERE ip_address = ? AND active = 1 LIMIT 1').get(ip);
          let insertedId = null;
          if (!existing) {
            const ins = await db.prepare(`
              INSERT INTO blocked_ips (ip_address, reason, source_alert_id, scope, active, created_by, created_at)
              VALUES (?, ?, ?, 'npm', 1, ?, ?)
            `).run(ip, alert?.title || 'Diblokir dari AegisWeb', alertId, actorUsername, new Date().toISOString());
            insertedId = Number(ins.lastInsertRowid);
          }
          try {
            const npmResult = await syncNginxBlocklist(db, node, config);
            outputText = `${existing ? `IP ${ip} sudah tercatat diblokir. ` : ''}${npmResult}`;
          } catch (err) {
            if (insertedId) {
              await db.prepare('UPDATE blocked_ips SET active = 0 WHERE id = ?').run(insertedId);
              try { await syncNginxBlocklist(db, node, config); } catch { /* preserve the original failure */ }
            }
            throw err;
          }
        } else {
          outputText = isSimulation
            ? `[SIMULASI] IP ${ip} akan diblokir pada semua website melalui NPM.`
            : `[DRY-RUN] Akan memblokir IP ${ip} pada semua website melalui NPM; belum ada perubahan.`;
        }
        break;
      }

      case 'UNBLOCK_IP': {
        const ip = String(target || '').trim();
        if (!isValidIpOrCidr(ip)) throw new Error('Alamat IP tidak valid');
        commandPreview = `sudo ufw delete deny from ${ip} && update aegis-blocklist.conf && nginx -s reload`;
        if (!effectiveDryRun) {
          await db.prepare('UPDATE blocked_ips SET active = 0, unblocked_at = ?, unblocked_by = ? WHERE ip_address = ? AND active = 1')
            .run(new Date().toISOString(), actorUsername, ip);
          const ufwRes = await runNodeCommand(node, 'ufw', ['delete', 'deny', 'from', ip]);
          const nginxSync = await syncNginxBlocklist(db, node, config);
          outputText = `IP ${ip} dibuka dari blocklist. UFW: ${ufwRes.ok ? 'OK' : ufwRes.stderr}. ${nginxSync}`;
        } else {
          outputText = `[DRY-RUN] Akan membuka blokir IP ${ip}`;
        }
        break;
      }

      case 'UNBLOCK_IP_NPM': {
        const ip = String(target || '').trim();
        if (!isValidIpOrCidr(ip)) throw new Error('Alamat IP tidak valid');
        commandPreview = `Hapus deny ${ip} dari blocklist NPM, uji konfigurasi, lalu reload Nginx`;
        rollbackAction = `BLOCK_IP_NPM:${ip}`;
        if (!effectiveDryRun) {
          const activeRows = await db.prepare(`
            SELECT id FROM blocked_ips WHERE ip_address = ? AND scope = 'npm' AND active = 1
          `).all(ip);
          if (!activeRows.length) throw new Error('Blokir NPM aktif tidak ditemukan');
          await db.prepare(`
            UPDATE blocked_ips SET active = 0, unblocked_at = ?, unblocked_by = ?
            WHERE ip_address = ? AND scope = 'npm' AND active = 1
          `).run(new Date().toISOString(), actorUsername, ip);
          try {
            outputText = await syncNginxBlocklist(db, node, config);
          } catch (err) {
            for (const row of activeRows) {
              await db.prepare('UPDATE blocked_ips SET active = 1, unblocked_at = NULL, unblocked_by = NULL WHERE id = ?')
                .run(row.id);
            }
            try { await syncNginxBlocklist(db, node, config); } catch { /* preserve the original failure */ }
            throw err;
          }
        } else {
          outputText = `[DRY-RUN] Akan membuka blokir NPM untuk IP ${ip}.`;
        }
        break;
      }

      case 'BLOCK_PORT_UFW': {
        const port = Number(target);
        if (!Number.isInteger(port) || port < 1 || port > 65535 || port === 22 || port === 80 || port === 443) {
          throw new Error('Port tidak valid atau termasuk port esensial (22/80/443)');
        }
        commandPreview = `sudo ufw deny ${port}/tcp`;
        rollbackAction = `ufw delete deny ${port}/tcp`;
        if (!effectiveDryRun) {
          const statusRes = await runNodeCommand(node, 'ufw', ['status']);
          if (!statusRes.ok || !/^Status:\s+active/im.test(statusRes.stdout)) {
            throw new Error('UFW tidak aktif atau tidak dapat diakses pada node ini; port tidak diubah');
          }
          const ufwRes = await runNodeCommand(node, 'ufw', ['deny', `${port}/tcp`]);
          if (!ufwRes.ok) throw new Error(`Gagal menutup port lewat UFW: ${ufwRes.stderr || 'izin firewall tidak tersedia'}`);
          outputText = `Port ${port}/tcp berhasil ditutup via UFW.`;
        } else {
          outputText = `[${isSimulation ? 'SIMULASI' : 'DRY-RUN'}] Akan menutup port ${port}/tcp via UFW.`;
        }
        break;
      }

      case 'RESTART_CONTAINER': {
        const containerName = String(target || '').trim();
        if (!validateContainerName(containerName)) throw new Error('Nama container tidak valid');
        if (/^aegisweb(?:-local)?$/i.test(containerName)) {
          throw new Error('Container AegisWeb tidak dapat me-restart dirinya sendiri; gunakan terminal pada host agar dashboard tidak terputus');
        }
        commandPreview = `docker restart ${containerName}`;
        if (!effectiveDryRun) {
          const res = await controlDockerContainer(node, containerName, 'restart');
          outputText = res.message;
        } else {
          outputText = `[${isSimulation ? 'SIMULASI' : 'DRY-RUN'}] Akan me-restart container ${containerName}.`;
        }
        break;
      }

      case 'RECOVER_WEBSITE': {
        const websiteId = Number(target);
        if (!Number.isInteger(websiteId) || websiteId <= 0) throw new Error('ID website tidak valid');
        const site = await db.prepare('SELECT * FROM websites WHERE id = ? AND enabled = 1').get(websiteId);
        if (!site) throw new Error('Website tidak ditemukan atau pemantauannya sedang nonaktif');
        if (!site.container_name || !validateContainerName(site.container_name)) {
          throw new Error('Nama container belum terhubung dengan website ini; restart otomatis dibatalkan demi keamanan');
        }
        if (/^(?:aegisweb(?:-local)?|npm|nginx-proxy-manager|postgres|redis|.*-(?:db|database|postgres|redis))$/i.test(site.container_name)) {
          throw new Error(`Container ${site.container_name} termasuk layanan inti atau database dan tidak dapat di-restart lewat pemulihan per website`);
        }
        const recoveryNode = site.node_id
          ? await db.prepare('SELECT * FROM server_nodes WHERE id = ?').get(site.node_id)
          : node;
        if (!recoveryNode) throw new Error('Node server website tidak ditemukan');

        commandPreview = `Uji ${site.url}; restart ${site.container_name} bila masih gagal; uji ulang hingga pulih`;
        if (effectiveDryRun) {
          outputText = `[${isSimulation ? 'SIMULASI' : 'DRY-RUN'}] Akan memeriksa ${site.url}, lalu me-restart container ${site.container_name} hanya bila website masih tidak dapat diakses.`;
          break;
        }

        let probe = await probeWebsite(site, null);
        if (probe.ok) {
          probe = await probeWebsite(site, db);
          if (!probe.ok) {
            throw new Error(`Website ${site.name} masih gagal saat pengecekan konfirmasi: ${probe.error || `HTTP ${probe.httpCode || 'tidak diketahui'}`}`);
          }
          outputText = `Website ${site.name} sudah merespons HTTP ${probe.httpCode || 'tanpa kode HTTP'}; restart container tidak diperlukan.`;
          break;
        }

        if (/ENOTFOUND|EAI_AGAIN/i.test(probe.error || '')) {
          throw new Error(`Pemulihan otomatis dibatalkan karena DNS gagal (${probe.error}). Periksa record DNS domain; restart container tidak memperbaiki DNS.`);
        }

        const restartResult = await controlDockerContainer(recoveryNode, site.container_name, 'restart');
        let recoveredProbe = null;
        for (let attempt = 0; attempt < 3; attempt += 1) {
          await new Promise((resolve) => setTimeout(resolve, 1500));
          recoveredProbe = await probeWebsite(site, null);
          if (recoveredProbe.ok) break;
        }

        if (!recoveredProbe?.ok) {
          const finalProbe = await probeWebsite(site, db);
          if (!finalProbe.ok) {
            throw new Error(`${restartResult.message}, tetapi ${site.url} tetap tidak dapat diakses setelah tiga pengecekan. Periksa log container, upstream NPM, jaringan Docker, dan database aplikasi.`);
          }
          outputText = `${restartResult.message}. Website ${site.name} kembali merespons HTTP ${finalProbe.httpCode || 'tanpa kode HTTP'} setelah pengecekan konfirmasi.`;
          break;
        }

        const savedProbe = await probeWebsite(site, db);
        if (!savedProbe.ok) {
          throw new Error(`Container sudah di-restart, tetapi pengecekan terakhir masih gagal: ${savedProbe.error || `HTTP ${savedProbe.httpCode || 'tidak diketahui'}`}. Periksa upstream NPM dan log aplikasi.`);
        }
        outputText = `${restartResult.message}. Website ${site.name} kembali merespons HTTP ${savedProbe.httpCode || 'tanpa kode HTTP'} setelah pemulihan.`;
        break;
      }

      case 'TERMINATE_DB_SESSION': {
        const [dbIdStr, pidStr] = String(target || '').split(':');
        const dbTarget = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(dbIdStr));
        const pid = Number(pidStr);
        if (!Number.isInteger(pid) || pid <= 0) throw new Error('Target PID tidak valid (format: <dbTargetId>:<pid>)');
        commandPreview = `SELECT pg_terminate_backend(${pid});`;
        if (!effectiveDryRun) {
          if (!dbTarget) throw new Error('Target database tidak ditemukan');
          const res = await terminatePostgresSession(dbTarget, config, pid);
          outputText = res.terminated
            ? `Sesi PostgreSQL PID ${pid} berhasil diputus.`
            : `PID ${pid} sudah selesai atau tidak ditemukan.`;
        } else {
          outputText = `[${isSimulation ? 'SIMULASI' : 'DRY-RUN'}] Akan memutus sesi PostgreSQL PID ${pid}.`;
        }
        break;
      }

      case 'LOCK_DB_ROLE': {
        const [dbIdStr, roleName] = String(target || '').split(':');
        if (!validatePgIdentifier(roleName)) throw new Error('Nama role PostgreSQL tidak valid');
        const dbTarget = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(dbIdStr));
        commandPreview = `ALTER ROLE "${roleName}" NOLOGIN;`;
        rollbackAction = `ALTER ROLE "${roleName}" LOGIN;`;
        if (!effectiveDryRun) {
          if (!dbTarget) throw new Error('Target database tidak ditemukan');
          await setPostgresRoleLogin(dbTarget, config, roleName, false);
          outputText = `Role database "${roleName}" berhasil dikunci (NOLOGIN).`;
        } else {
          outputText = `[${isSimulation ? 'SIMULASI' : 'DRY-RUN'}] Akan mengunci role database ${roleName}.`;
        }
        break;
      }

      case 'TRIGGER_EMERGENCY_BACKUP': {
        const [dbIdStr, dbName] = String(target || '').split(':');
        if (!validatePgIdentifier(dbName)) throw new Error('Nama database tidak valid');
        const dbTarget = await db.prepare('SELECT * FROM db_targets WHERE id = ?').get(Number(dbIdStr));
        commandPreview = `pg_dump -Fc ${dbName} | gzip > ${dbName}_emergency.backup.gz`;
        if (!effectiveDryRun) {
          if (!dbTarget) throw new Error('Target database tidak ditemukan');
          const b = await createPostgresBackup(dbTarget, config, db, dbName, actorUsername);
          outputText = `Backup darurat ${dbName} selesai (${b.sizeBytes} bytes, SHA-256: ${b.sha256.slice(0, 16)}...)`;
        } else {
          outputText = `[${isSimulation ? 'SIMULASI' : 'DRY-RUN'}] Akan membuat emergency backup database ${dbName}.`;
        }
        break;
      }

      case 'APPLY_NGINX_HARDENING': {
        commandPreview = `write aegis-security.conf && nginx -t && nginx -s reload`;
        if (!effectiveDryRun) {
          outputText = await syncNginxBlocklist(db, node, config);
        } else {
          outputText = `[${isSimulation ? 'SIMULASI' : 'DRY-RUN'}] Akan menerapkan snippet hardening Nginx & reload aman.`;
        }
        break;
      }

      case 'FIX_ENV_PERMISSIONS': {
        const envPath = String(target || '').trim();
        if (!envPath.endsWith('/.env') || envPath.includes('..')) {
          throw new Error('Path .env tidak valid');
        }
        commandPreview = `chmod 600 ${envPath}`;
        if (!effectiveDryRun) {
          if (node?.mode === 'ssh') {
            const res = await runNodeCommand(node, 'chmod', ['600', envPath]);
            if (!res.ok) throw new Error(res.stderr);
          } else {
            fs.chmodSync(envPath, 0o600);
          }
          outputText = `Permission ${envPath} berhasil dikunci ke 0600.`;
        } else {
          outputText = `[${isSimulation ? 'SIMULASI' : 'DRY-RUN'}] Akan menjalankan chmod 600 ${envPath}.`;
        }
        break;
      }

      default:
        throw new Error(`Tipe aksi remediasi tidak dikenal: ${actionType}`);
    }
  } catch (err) {
    status = 'failed';
    outputText = sanitizeLogText(err.message || 'Gagal menjalankan aksi remediasi', 1500);
  }

  const now = new Date().toISOString();
  const runRes = await db.prepare(`
    INSERT INTO remediation_runs (
      alert_id, playbook_id, action_type, target, mode, dry_run,
      status, command_preview, output_text, rollback_action, executed_by, executed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    alertId,
    playbookId,
    actionType,
    String(target || ''),
    mode,
    effectiveDryRun ? 1 : 0,
    status,
    commandPreview,
    outputText,
    rollbackAction,
    actorUsername,
    now
  );

  if (status === 'success' && alertId && !effectiveDryRun) {
    await db.prepare("UPDATE alerts SET status = 'mitigated', resolved_at = ?, resolved_by = ? WHERE id = ?")
      .run(now, actorUsername, alertId);
  } else if (status === 'success' && alertId && isSimulation) {
    await db.prepare("UPDATE alerts SET status = 'mitigated', resolved_at = ?, resolved_by = ? WHERE id = ?")
      .run(now, `${actorUsername} (simulasi)`, alertId);
  }

  await appendAuditLog(db, {
    actorUserId,
    actorUsername,
    actorRole,
    ipAddress: actorIp,
    action: `remediation.${actionType.toLowerCase()}`,
    targetType: alert ? alert.asset_type : 'system',
    targetId: String(target || alertId || '-'),
    status,
    details: { mode, dryRun: effectiveDryRun, alertId, commandPreview, outputText },
  });

  return {
    id: Number(runRes.lastInsertRowid),
    status,
    dryRun: effectiveDryRun,
    commandPreview,
    outputText,
    rollbackAction,
    executedAt: now,
  };
}

async function syncNginxBlocklist(db, node, config) {
  const activeIps = [...new Set((await db.prepare('SELECT ip_address FROM blocked_ips WHERE active = 1').all())
    .map((r) => String(r.ip_address || '').trim())
    .filter((ip) => isValidIpOrCidr(ip)))];
  const snippet = generateNginxSecuritySnippet(activeIps);

  // Keep a copy for review and apply the managed block directly to NPM's
  // supported server_proxy.conf include. Never overwrite other custom rules.
  const outDir = path.join(path.dirname(config.dbPath), 'nginx-snippets');
  fs.mkdirSync(outDir, { recursive: true });
  const localSnippetPath = path.join(outDir, 'aegis-security.conf');
  fs.writeFileSync(localSnippetPath, snippet, 'utf8');

  const npmDataDir = config.npmDataDir || node?.npm_data_dir || '';
  const npmContainer = config.npmContainerName || 'npm';
  if (!npmDataDir) throw new Error('NPM_DATA_DIR belum dikonfigurasi');
  if (!validateContainerName(npmContainer)) throw new Error('NPM_CONTAINER_NAME tidak valid');
  const customDir = path.join(npmDataDir, 'nginx', 'custom');
  const targetConf = path.join(customDir, 'server_proxy.conf');
  const startMarker = '# BEGIN AEGISWEB MANAGED SECURITY';
  const endMarker = '# END AEGISWEB MANAGED SECURITY';
  const previous = fs.existsSync(targetConf) ? fs.readFileSync(targetConf, 'utf8') : null;
  const current = previous || '';
  const hasStart = current.includes(startMarker);
  const hasEnd = current.includes(endMarker);
  if (hasStart !== hasEnd) throw new Error('Penanda konfigurasi AegisWeb di server_proxy.conf tidak lengkap; file tidak diubah');
  const managed = `${startMarker}\n${snippet.trim()}\n${endMarker}`;
  const next = hasStart
    ? current.replace(new RegExp(`${startMarker}[\\s\\S]*?${endMarker}`), managed)
    : `${current.trimEnd()}${current.trim() ? '\n\n' : ''}${managed}\n`;
  fs.mkdirSync(customDir, { recursive: true });
  const tempConf = `${targetConf}.aegis-tmp`;
  const restorePrevious = () => {
    if (previous === null) fs.rmSync(targetConf, { force: true });
    else fs.writeFileSync(targetConf, previous, { encoding: 'utf8', mode: 0o640 });
    fs.rmSync(tempConf, { force: true });
  };
  fs.writeFileSync(tempConf, next, { encoding: 'utf8', mode: 0o640 });
  fs.renameSync(tempConf, targetConf);

  const testRes = await runLocalCommand('docker', ['exec', npmContainer, 'nginx', '-t']);
  if (!testRes.ok) {
    restorePrevious();
    throw new Error(`NPM menolak konfigurasi baru; konfigurasi lama dipulihkan. ${testRes.stderr}`);
  }
  const reloadRes = await runLocalCommand('docker', ['exec', npmContainer, 'nginx', '-s', 'reload']);
  if (!reloadRes.ok) {
    restorePrevious();
    await runLocalCommand('docker', ['exec', npmContainer, 'nginx', '-s', 'reload']);
    throw new Error(`Reload NPM gagal; konfigurasi lama dipulihkan. ${reloadRes.stderr}`);
  }
  return `Blocklist aktif pada semua Proxy Host NPM (${activeIps.length} IP). Konfigurasi diuji dan Nginx berhasil di-reload.`;
}

export async function evaluateAutoPlaybooks(db, config) {
  const globalRow = await db.prepare("SELECT value_json FROM app_settings WHERE key = 'auto_remediate_global'").get();
  const globalCfg = parseSafeJson(globalRow?.value_json, { enabled: false });
  if (!globalCfg?.enabled) return [];

  const playbooks = await db.prepare('SELECT * FROM playbooks WHERE enabled = 1').all();
  const openAlerts = await db.prepare("SELECT * FROM alerts WHERE status = 'open' AND is_simulation = 0").all();
  const executed = [];

  for (const pb of playbooks) {
    if (pb.last_triggered_at) {
      const elapsedSec = (Date.now() - new Date(pb.last_triggered_at).getTime()) / 1000;
      if (elapsedSec < pb.cooldown_sec) continue;
    }

    const minRank = SEVERITY_RANK[pb.min_severity] || 3;
    const matching = openAlerts.filter(
      (a) => a.category === pb.trigger_category && (SEVERITY_RANK[a.severity] || 0) >= minRank
    );

    for (const alert of matching) {
      const evidence = parseSafeJson(alert.technical_evidence_json, {});
      const autoActions = parseSafeJson(alert.auto_actions_json, []);
      const candidateAction = autoActions.find((act) => act.type === pb.action_type);
      if (!candidateAction) continue;

      const hitCount = Number(evidence.hitCount || alert.occurrence_count || 1);
      if (hitCount < pb.threshold_count) continue;

      const res = await executeRemediationAction({
        db,
        config,
        actionType: pb.action_type,
        target: candidateAction.target,
        alertId: alert.id,
        playbookId: pb.id,
        mode: 'auto_playbook',
        dryRun: Boolean(pb.dry_run),
        actorUsername: `playbook:${pb.code}`,
        actorRole: 'system',
      });
      await db.prepare('UPDATE playbooks SET last_triggered_at = ? WHERE id = ?').run(new Date().toISOString(), pb.id);
      executed.push({ playbook: pb.code, alertId: alert.id, result: res });
      break;
    }
  }
  return executed;
}
