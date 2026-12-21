import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, severityBadge, statusBadge, formatTime } from '../dom.js';

export async function renderOverviewView(root, ctx) {
  const data = await apiFetch('/api/overview');

  const gettingStarted = el(
    'section',
    { className: 'card', 'aria-label': 'Cara membaca halaman' },
    el('h2', { text: 'Mulai dari ringkasan ini' }),
    el('p', { text: 'Angka di bawah membantu melihat apakah website dan server berjalan normal. Jika ada peringatan, buka detailnya dulu sebelum mengambil tindakan.' }),
    el('p', { className: 'muted', text: 'Peringatan adalah petunjuk untuk diperiksa, bukan bukti pasti bahwa seseorang menyerang.' }),
    el('p', { className: 'muted', text: 'PC lokal Anda (192.168.66.235) dilindungi dan tidak dihitung sebagai sumber ancaman.' })
  );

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
      el('span', { className: 'muted', text: 'Kondisi umum' }),
      el('div', { className: `kpi-value`, text: `${data.postureScore}/100` }),
      el('span', { className: `badge ${scoreCls}`, text: data.postureScore >= 85 ? 'Berjalan baik' : data.postureScore >= 60 ? 'Perlu dilihat' : 'Perlu diperiksa' }),
      el('p', { className: 'muted', text: 'Ringkasan dari pemeriksaan website, database, dan server. Skor bukan kepastian bebas ancaman.' })
    ),
    el(
      'article',
      { className: 'card' },
      el('span', { className: 'muted', text: 'Peringatan yang perlu dilihat' }),
      el('div', { className: 'kpi-value', text: String(data.openAlertsCount) }),
      el('span', { className: 'muted', text: 'Buka “Peringatan” untuk membaca penyebabnya.' })
    ),
    el(
      'article',
      { className: 'card' },
      el('span', { className: 'muted', text: 'Website yang berjalan' }),
      el('div', { className: 'kpi-value', text: `${data.websitesSummary.healthy}/${data.websitesSummary.total}` }),
      el('span', { className: 'muted', text: `${data.websitesSummary.down} tidak dapat dibuka • ${data.websitesSummary.degraded} sedang bermasalah` })
    ),
    el(
      'article',
      { className: 'card' },
      el('span', { className: 'muted', text: 'Database yang terhubung' }),
      el('div', { className: 'kpi-value', text: `${data.databasesSummary.connected}/${data.databasesSummary.total}` }),
      el('span', { className: 'muted', text: 'Database yang terhubung / seluruh database terdaftar' })
    )
  );

  const drillCard = el(
    'section',
    { className: 'card' },
    el(
      'div',
      { className: 'card-header' },
      el('h2', { text: 'Latihan deteksi (simulasi)' }),
      el(
        'div',
        { className: 'btn-row' },
        el('button', {
          type: 'button',
          className: 'btn-primary',
          text: 'Jalankan latihan',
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
              text: `Hapus hasil latihan (${data.simulationCount})`,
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
      text: 'Latihan ini membuat contoh peringatan palsu agar Anda bisa melihat cara kerja menu. Latihan tidak menyerang website sungguhan. Hapus hasil latihan setelah selesai.',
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
      el('h2', { text: 'Peringatan terbaru' }),
      el('button', { type: 'button', className: 'btn-secondary btn-sm', text: 'Lihat semua peringatan', onClick: () => ctx.navigateTo('security') })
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

  clearAndAppend(root, gettingStarted, websiteIssueNotice, kpis, alertsCard, assetsSummaryCard, drillCard, runsCard);
}
