import { probeWebsite } from './httpMonitor.js';
import { collectDockerInventory, discoverDockerPostgresTargets } from '../collectors/dockerCollector.js';
import { collectNpmAndNginxState } from '../collectors/nginxCollector.js';
import { inspectPostgresTarget } from '../collectors/postgresCollector.js';
import { inspectRedisTarget } from '../collectors/redisCollector.js';
import { scanApplications } from '../collectors/appScanner.js';
import { collectHostMetrics } from '../collectors/hostCollector.js';
import { evaluateAutoPlaybooks } from './remediationEngine.js';
import { prune24hData } from './accessTracker.js';
import { importProxyWebsites } from './websiteDiscovery.js';
import { runScheduledAssetBackupIfDue } from './assetBackupService.js';

export class MonitorLoop {
  constructor(db, config) {
    this.db = db;
    this.config = config;
    this.running = false;
    this.timer = null;
    this.initialTimer = null;
    this.lastSummary = null;
    this.startedAt = new Date().toISOString();
  }

  start() {
    if (this.config.disableBackgroundLoop || this.timer) return;
    // Delay initial scan by 1.5s so server binds promptly
    this.initialTimer = setTimeout(() => {
      this.initialTimer = null;
      this.runFullScan().catch(() => {});
    }, 1500).unref();

    const intervalMs = Math.min(
      this.config.probeIntervalSec,
      this.config.logScanIntervalSec,
      this.config.dbGuardIntervalSec
    ) * 1000;

    this.timer = setInterval(() => {
      this.runFullScan().catch(() => {});
    }, intervalMs);
    this.timer.unref();
  }

  async stop() {
    if (this.initialTimer) {
      clearTimeout(this.initialTimer);
      this.initialTimer = null;
    }
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    while (this.running) await new Promise((resolve) => setTimeout(resolve, 50));
  }

  async runFullScan() {
    if (this.running) return this.lastSummary;
    this.running = true;
    const startedAt = new Date().toISOString();
    try {
      const defaultNode = await this.db.prepare('SELECT * FROM server_nodes WHERE is_default = 1 LIMIT 1').get();
      const websites = await this.db.prepare('SELECT * FROM websites WHERE enabled = 1').all();

      const [httpResults, dockerState, nginxState, hostState, appState] = await Promise.all([
        Promise.all(websites.map((w) => probeWebsite(w, this.db))),
        collectDockerInventory(defaultNode, this.db),
        collectNpmAndNginxState(defaultNode, this.db),
        collectHostMetrics(defaultNode, this.db),
        scanApplications(defaultNode?.apps_root || this.config.appsScanRoot, this.db),
      ]);
      const discoveredWebsites = await importProxyWebsites(this.db, defaultNode, nginxState.proxyHosts || []);
      const discoveredDatabaseTargets = await discoverDockerPostgresTargets(this.db, this.config, defaultNode);

      // Determine publicly bound ports from Docker/Host for DB exposure checks
      const publicPorts = new Set();
      for (const c of dockerState.containers || []) {
        for (const p of c.ports || []) {
          const m = p.match(/^(?:0\.0\.0\.0|::):(\d+)->/);
          if (m) publicPorts.add(Number(m[1]));
        }
      }

      const dbTargets = await this.db.prepare('SELECT * FROM db_targets').all();
      const dbResults = [];
      for (const t of dbTargets) {
        const exposedPublicly = publicPorts.has(Number(t.port));
        if (t.engine === 'postgres') {
          dbResults.push(await inspectPostgresTarget(t, this.config, this.db, { exposedPublicly }));
        } else {
          dbResults.push(await inspectRedisTarget(t, this.config, this.db, { exposedPublicly }));
        }
      }
      const connectedDatabaseCount = dbResults.filter((result) => result.connected || ['connected', 'healthy'].includes(result.status)).length;
      const allDatabasesHealthy = dbResults.length === connectedDatabaseCount;

      const playbookExecutions = await evaluateAutoPlaybooks(this.db, this.config);
      runScheduledAssetBackupIfDue(this.db, this.config).catch(() => {});

      this.lastSummary = {
        startedAt,
        finishedAt: new Date().toISOString(),
        status: httpResults.some((result) => !result.ok) || !dockerState.connected || !allDatabasesHealthy
          ? 'degraded'
          : 'healthy',
        websitesProbed: httpResults.length,
        websitesDiscovered: discoveredWebsites,
        databaseTargetsDiscovered: discoveredDatabaseTargets.added,
        dockerConnected: dockerState.connected,
        containersCount: dockerState.containers?.length || 0,
        npmProxyHostsCount: nginxState.proxyHosts?.length || 0,
        appsScannedCount: appState.apps?.length || 0,
        databasesChecked: dbResults.length,
        databasesConnected: connectedDatabaseCount,
        hostHostname: hostState.hostname,
        playbookExecutions,
      };
      await this.db.prepare(`
        INSERT INTO monitor_runs (started_at, finished_at, status, summary_json, error_text)
        VALUES (?, ?, ?, ?, '')
      `).run(this.lastSummary.startedAt, this.lastSummary.finishedAt, this.lastSummary.status, JSON.stringify(this.lastSummary));
      await prune24hData(this.db);
      return this.lastSummary;
    } catch (err) {
      this.lastSummary = {
        startedAt,
        finishedAt: new Date().toISOString(),
        status: 'error',
        error: String(err.message || 'Pemindaian gagal').slice(0, 500),
      };
      await this.db.prepare(`
        INSERT INTO monitor_runs (started_at, finished_at, status, summary_json, error_text)
        VALUES (?, ?, 'error', ?, ?)
      `).run(startedAt, this.lastSummary.finishedAt, JSON.stringify(this.lastSummary), this.lastSummary.error).catch(() => {});
      throw err;
    } finally {
      this.running = false;
    }
  }
}
