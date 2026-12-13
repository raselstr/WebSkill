import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, severityBadge, statusBadge, formatTime } from '../dom.js';

export async function renderOverviewView(root, ctx) {
  const data = await apiFetch('/api/overview');

  document.getElementById('topbar-score').textContent = `${data.postureScore}/100`;
  const alertPill = document.getElementById('nav-alert-count');
  if (data.openAlertsCount > 0) {
    alertPill.textContent = String(data.openAlertsCount);
    alertPill.hidden = false;
  } else {
    alertPill.hidden = true;
  }

  const scoreCls = data.postureScore >= 85 ? 'ok' : data.postureScore >= 60 ? 'warn' : 'critical';
  const websiteIssues = data.websitesSummary.issues || [];
  const unavailableCount = websiteIssues.filter((w) => w.status === 'down').length;
  const allMonitoredAffected = data.websitesSummary.monitored > 0 && websiteIssues.length === data.websitesSummary.monitored;
  const websiteIssueNotice = websiteIssues.length
    ? el(
        'section',
        { className: `alert-banner ${unavailableCount > 0 ? 'critical' : 'warn'}`, role: 'status', 'aria-live': 'polite' },
        el('strong', {
          text: allMonitoredAffected
            ? `Semua ${data.websitesSummary.monitored} website yang dipantau mengalami kendala`
            : `${websiteIssues.length} website perlu diperiksa (${unavailableCount} tidak dapat diakses)`,
        }),
        el('ul', {}, websiteIssues.map((w) => el('li', {
          text: `${w.name}: ${w.status === 'down' ? 'tidak dapat diakses' : 'merespons dengan kendala'}${w.httpCode ? ` (HTTP ${w.httpCode})` : w.error ? ` (${w.error})` : ''}`,
        }))),
        el('p', { text: 'Buka daftar website untuk melihat diagnosis dan tindakan pemulihan yang tersedia.' }),
        el('button', { type: 'button', className: 'btn-primary btn-sm', text: 'Lihat Website & Solusi', onClick: () => ctx.navigateTo('websites') })
      )
    : null;

  const kpis = el(
    'section',
    { className: 'kpi-grid', 'aria-label': 'Ringkasan metrik' },
    el(
      'article',
      { className: 'card' },
      el('span', { className: 'muted', text: 'Skor Postur Keamanan' }),
      el('div', { className: `kpi-value`, text: `${data.postureScore}/100` }),
      el('span', { className: `badge ${scoreCls}`, text: data.postureScore >= 85 ? 'Aman Terkendali' : data.postureScore >= 60 ? 'Perlu Perhatian' : 'Berisiko Tinggi' }),
      el('p', { className: 'muted', text: data.postureScoreBasis })
    ),
    el(
      'article',
      { className: 'card' },
      el('span', { className: 'muted', text: 'Insiden Terbuka' }),
      el('div', { className: 'kpi-value', text: String(data.openAlertsCount) }),
      el('span', { className: 'muted', text: `Kritis: ${data.alertCounts.critical || 0} • Tinggi: ${data.alertCounts.high || 0} • Sedang: ${data.alertCounts.medium || 0}` })
    ),
    el(
      'article',
      { className: 'card' },
      el('span', { className: 'muted', text: 'Status Website' }),
      el('div', { className: 'kpi-value', text: `${data.websitesSummary.healthy}/${data.websitesSummary.total}` }),
      el('span', { className: 'muted', text: `Down: ${data.websitesSummary.down} • Terganggu: ${data.websitesSummary.degraded}` })
    ),
    el(
      'article',
      { className: 'card' },
      el('span', { className: 'muted', text: 'Database & IP Diblokir' }),
      el('div', { className: 'kpi-value', text: `${data.databasesSummary.connected}/${data.databasesSummary.total} DB` }),
      el('span', { className: 'muted', text: `IP Aktif Diblokir: ${data.blockedIpsCount} • Auto-Mitigasi: ${data.autoRemediateEnabled ? 'ON' : 'OFF'}` })
    )
  );

  const drillCard = el(
    'section',
    { className: 'card' },
    el(
      'div',
      { className: 'card-header' },
      el('h2', { text: 'Uji Deteksi & Simulasi Serangan (Security Drill)' }),
      el(
        'div',
        { className: 'btn-row' },
        el('button', {
          type: 'button',
          className: 'btn-primary',
          text: 'Jalankan Simulasi Serangan',
          onClick: async () => {
            const res = await apiFetch('/api/drill/run', { method: 'POST' });
            ctx.showToast(`Simulasi menyuntikkan ${res.totalInjected} skenario ancaman (SQLi, .env 200, DB Theft, Container OOM)`, 'warn');
            ctx.navigateTo('overview');
          },
        }),
        data.simulationCount > 0
          ? el('button', {
              type: 'button',
              className: 'btn-secondary',
              text: `Bersihkan Simulasi (${data.simulationCount})`,
              onClick: async () => {
                await apiFetch('/api/drill/clear', { method: 'DELETE' });
                ctx.showToast('Data simulasi dibersihkan', 'ok');
                ctx.navigateTo('overview');
              },
            })
          : null
      )
    ),
    el('p', {
      className: 'muted',
      text: 'Gunakan tombol di atas untuk menguji seluruh sensor deteksi (SQL Injection, kebocoran .env, pencurian database COPY/pg_dump, dan container crash) beserta panduan manual & remediasi otomatis tanpa mengganggu produksi.',
    })
  );

  const alertsTable = createResponsiveTable({
    caption: 'Daftar insiden keamanan dan error prioritas',
    columns: [
      { label: 'Masalah / Insiden', render: (a) => el('button', { type: 'button', className: 'btn-secondary btn-sm', text: a.title, onClick: () => ctx.openIncidentDialog(a, () => ctx.navigateTo('overview')) }) },
      { label: 'Tingkat', render: (a) => severityBadge(a.severity) },
      { label: 'Aset', key: 'asset_name' },
      { label: 'Sumber', render: (a) => el('span', { className: 'badge', text: a.is_simulation ? `${a.source} (simulasi)` : a.source }) },
      { label: 'Terakhir', render: (a) => formatTime(a.last_seen_at) },
      { label: 'Aksi', render: (a) => el('button', { type: 'button', className: 'btn-primary btn-sm', text: 'Detail & Atasi', onClick: () => ctx.openIncidentDialog(a, () => ctx.navigateTo('overview')) }) },
    ],
    rows: data.topAlerts,
  });

  const alertsCard = el(
    'section',
    { className: 'card' },
    el(
      'div',
      { className: 'card-header' },
      el('h2', { text: 'Insiden & Error Aktif Prioritas' }),
      el('button', { type: 'button', className: 'btn-secondary btn-sm', text: 'Lihat Semua Insiden', onClick: () => ctx.navigateTo('security') })
    ),
    alertsTable
  );

  const runsTable = createResponsiveTable({
    caption: 'Riwayat eksekusi remediasi terbaru',
    columns: [
      { label: 'Aksi', render: (r) => r.action_type === 'RECOVER_WEBSITE' ? 'Pulihkan website & cek ulang' : r.action_type },
      { label: 'Target', key: 'target' },
      { label: 'Status', render: (r) => statusBadge(r.status) },
      { label: 'Mode', render: (r) => `${r.mode}${r.dry_run ? ' (dry-run)' : ''}` },
      { label: 'Oleh', key: 'executed_by' },
      { label: 'Waktu', render: (r) => formatTime(r.executed_at) },
    ],
    rows: data.recentRuns,
  });

  const runsCard = el(
    'section',
    { className: 'card' },
    el('h2', { text: 'Tindakan Remediasi Terbaru' }),
    runsTable
  );

  const assetsSummaryCard = el(
    'div',
    { className: 'two-col' },
    el(
      'section',
      { className: 'card' },
      el(
        'div',
        { className: 'card-header' },
        el('h2', { text: 'Status Website Terdaftar' }),
        el('button', { type: 'button', className: 'btn-secondary btn-sm', text: 'Kelola Website', onClick: () => ctx.navigateTo('websites') })
      ),
      createResponsiveTable({
        caption: 'Ringkasan status website',
        columns: [
          { label: 'Website', key: 'name' },
          { label: 'Status', render: (w) => statusBadge(w.last_status) },
          { label: 'HTTP / Latensi', render: (w) => `${w.last_http_code || '-'} / ${w.last_latency_ms ? `${w.last_latency_ms}ms` : '-'}` },
        ],
        rows: data.websites || [],
      })
    ),
    el(
      'section',
      { className: 'card' },
      el(
        'div',
        { className: 'card-header' },
        el('h2', { text: 'Status Database Terdaftar' }),
        el('button', { type: 'button', className: 'btn-secondary btn-sm', text: 'Kontrol Database', onClick: () => ctx.navigateTo('database') })
      ),
      createResponsiveTable({
        caption: 'Ringkasan status database',
        columns: [
          { label: 'Database', key: 'name' },
          { label: 'Engine', render: (d) => d.engine.toUpperCase() },
          { label: 'Status', render: (d) => statusBadge(d.status) },
          { label: 'Skor', render: (d) => `${d.security_score ?? 0}/100` },
        ],
        rows: data.databases || [],
      })
    )
  );

  clearAndAppend(root, websiteIssueNotice, kpis, drillCard, alertsCard, assetsSummaryCard, runsCard);
}
