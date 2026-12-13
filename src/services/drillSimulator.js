import { analyzeNginxLines, upsertAlert } from './threatAnalyzer.js';
import { analyzePgExfiltrationIndicators } from '../collectors/postgresCollector.js';

export async function runSecurityDrill(db) {
  const simulatedNginxLogs = [
    '198.51.100.77 - - [13/Dec/2026:14:20:01 +0700] "GET /api/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 500 512 "-" "sqlmap/1.8"',
    '198.51.100.77 - - [13/Dec/2026:14:20:02 +0700] "GET /api/items?id=1\' OR 1=1-- HTTP/1.1" 403 210 "-" "sqlmap/1.8"',
    '198.51.100.77 - - [13/Dec/2026:14:20:03 +0700] "GET /../../etc/passwd HTTP/1.1" 400 180 "-" "Mozilla/5.0"',
    '203.0.113.44 - - [13/Dec/2026:14:21:10 +0700] "GET /.env HTTP/1.1" 200 846 "-" "nuclei/3.2"',
    '203.0.113.44 - - [13/Dec/2026:14:21:12 +0700] "GET /.git/config HTTP/1.1" 404 162 "-" "nuclei/3.2"',
    '192.0.2.88 - - [13/Dec/2026:14:22:01 +0700] "POST /admin/login HTTP/1.1" 401 112 "-" "python-requests/2.31"',
    '192.0.2.88 - - [13/Dec/2026:14:22:02 +0700] "POST /admin/login HTTP/1.1" 401 112 "-" "python-requests/2.31"',
    '192.0.2.88 - - [13/Dec/2026:14:22:03 +0700] "POST /admin/login HTTP/1.1" 401 112 "-" "python-requests/2.31"',
    '192.0.2.88 - - [13/Dec/2026:14:22:04 +0700] "POST /admin/login HTTP/1.1" 401 112 "-" "python-requests/2.31"',
    '192.0.2.88 - - [13/Dec/2026:14:22:05 +0700] "POST /admin/login HTTP/1.1" 401 112 "-" "python-requests/2.31"',
    '192.0.2.88 - - [13/Dec/2026:14:22:06 +0700] "POST /admin/login HTTP/1.1" 401 112 "-" "python-requests/2.31"',
    '2026/12/13 14:22:30 [error] 12#12: *91 connect() failed (111: Connection refused) while connecting to upstream, client: 198.51.100.12, server: perjadin.example.id, request: "GET / HTTP/1.1"',
    '2026/12/13 14:22:31 [error] 12#12: *92 upstream timed out (110: Connection timed out) while reading response header from upstream',
  ];

  const nginxAlerts = analyzeNginxLines(simulatedNginxLogs, { assetName: 'simulasi-portal.local', isSimulation: true });

  const pgAlerts = analyzePgExfiltrationIndicators({
    target: { id: 999, name: 'postgres-simulasi', host: 'postgres', port: 5432 },
    activities: [
      {
        pid: 48291,
        usename: 'raselstr',
        datname: 'perjadin_apps',
        client_addr: '203.0.113.99',
        application_name: 'pg_dump',
        duration_sec: 42,
        query: 'COPY (SELECT * FROM users_credentials) TO STDOUT WITH CSV',
      },
    ],
    exposedPublicly: true,
  }).map((a) => ({ ...a, dedupeKey: `sim:${a.dedupeKey}`, source: 'drill', isSimulation: true }));

  const containerSimAlert = {
    dedupeKey: 'sim:docker:perjadin-web:oom',
    source: 'drill',
    assetType: 'container',
    assetName: 'perjadin-web',
    severity: 'high',
    category: 'container_failure',
    title: '[SIMULASI] Container perjadin-web mengalami OOMKilled (Exit 137)',
    summary: 'Simulasi container aplikasi kehabisan memori dan mengakibatkan 502 Bad Gateway pada Nginx Proxy Manager.',
    technicalEvidence: { container: 'perjadin-web', exitCode: 137, memoryLimitMb: 512, simulated: true },
    impactDescription: 'Website terkait tidak dapat diakses hingga container pulih.',
    manualSteps: [
      'Cek log error terakhir: `docker logs --tail 100 perjadin-web`',
      'Tingkatkan batas memori di `docker-compose.yml` atau restart container.',
    ],
    autoActions: [{ type: 'RESTART_CONTAINER', label: 'Restart Container perjadin-web', target: 'perjadin-web', risk: 'medium' }],
    isSimulation: true,
  };

  const all = [...nginxAlerts, ...pgAlerts, containerSimAlert];
  let created = 0;
  for (const a of all) {
    const res = await upsertAlert(db, a);
    if (res.isNew) created += 1;
  }
  return { totalInjected: all.length, created };
}

export async function clearSimulationDrills(db) {
  const res = await db.prepare('DELETE FROM alerts WHERE is_simulation = 1').run();
  return { deleted: res.changes };
}
