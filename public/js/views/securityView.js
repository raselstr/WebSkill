import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, severityBadge, statusBadge, formatTime } from '../dom.js';

export async function renderSecurityView(root, ctx) {
  let filterStatus = 'open';
  let filterSeverity = '';

  const listWrap = el('div', { className: 'view-root' });

  async function loadContent() {
    const params = new URLSearchParams();
    if (filterStatus) params.set('status', filterStatus);
    if (filterSeverity) params.set('severity', filterSeverity);

    const [{ alerts }, { blockedIps }] = await Promise.all([
      apiFetch(`/api/alerts?${params.toString()}`),
      apiFetch('/api/blocked-ips'),
    ]);

    const filterForm = el(
      'search',
      { className: 'card' },
      el(
        'div',
        { className: 'form-grid' },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'flt-status', text: 'Filter Status' }),
          el(
            'select',
            {
              id: 'flt-status',
              onChange: (e) => {
                filterStatus = e.target.value;
                loadContent();
              },
            },
            el('option', { value: 'open', selected: filterStatus === 'open', text: 'Terbuka (Open)' }),
            el('option', { value: 'acknowledged', selected: filterStatus === 'acknowledged', text: 'Ditinjau' }),
            el('option', { value: 'mitigated', selected: filterStatus === 'mitigated', text: 'Sudah Dimitigasi' }),
            el('option', { value: 'resolved', selected: filterStatus === 'resolved', text: 'Selesai' }),
            el('option', { value: '', selected: filterStatus === '', text: 'Semua Status' })
          )
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'flt-sev', text: 'Filter Keparahan' }),
          el(
            'select',
            {
              id: 'flt-sev',
              onChange: (e) => {
                filterSeverity = e.target.value;
                loadContent();
              },
            },
            el('option', { value: '', selected: filterSeverity === '', text: 'Semua Tingkat' }),
            el('option', { value: 'critical', selected: filterSeverity === 'critical', text: 'KRITIS' }),
            el('option', { value: 'high', selected: filterSeverity === 'high', text: 'TINGGI' }),
            el('option', { value: 'medium', selected: filterSeverity === 'medium', text: 'SEDANG' }),
            el('option', { value: 'low', selected: filterSeverity === 'low', text: 'RENDAH' })
          )
        )
      )
    );

    const alertsTable = createResponsiveTable({
      caption: 'Tabel insiden keamanan, error, dan pencurian data',
      columns: [
        { label: 'Judul Insiden', render: (a) => el('div', {}, el('strong', { text: a.title }), el('div', { className: 'muted', text: a.summary })) },
        {
          label: 'Penilaian Bukti',
          render: (a) => {
            const classification = a.technicalEvidence?.classification;
            const labels = {
              possible_exposure: ['danger', 'Potensi akses sensitif'],
              blocked_or_missing_probe: ['warn', 'Percobaan 4xx'],
              exploit_attempt: ['danger', 'Percobaan eksploitasi'],
              suspicious_request: ['warn', 'Perlu ditinjau'],
              scanner_activity: ['neutral', 'Pemindaian'],
            };
            const [tone, label] = labels[classification] || ['neutral', 'Perlu pemeriksaan'];
            const confidence = a.technicalEvidence?.confidence;
            return el('div', {}, el('span', { className: `badge ${tone}`, text: label }), confidence ? el('div', { className: 'muted', text: `Keyakinan ${confidence}` }) : null);
          },
        },
        { label: 'Keparahan', render: (a) => severityBadge(a.severity) },
        { label: 'Kategori', key: 'category' },
        { label: 'Aset', key: 'asset_name' },
        { label: 'Status', render: (a) => statusBadge(a.status) },
        { label: 'Muncul', render: (a) => `${a.occurrence_count}x (${formatTime(a.last_seen_at)})` },
        {
          label: 'Penanganan',
          render: (a) =>
            el('button', {
              type: 'button',
              className: 'btn-primary btn-sm',
              text: 'Panduan & Atasi',
              onClick: () => ctx.openIncidentDialog(a, loadContent),
            }),
        },
      ],
      rows: alerts,
    });

    const blockForm = el(
      'form',
      {
        className: 'form-grid',
        onSubmit: async (e) => {
          e.preventDefault();
          const fd = new FormData(e.currentTarget);
          try {
            const res = await apiFetch('/api/blocked-ips', {
              method: 'POST',
              body: { ipAddress: fd.get('ipAddress'), scope: 'npm' },
            });
            ctx.showToast(res.outputText, 'ok');
            loadContent();
          } catch (err) {
            ctx.showToast(err.message, 'danger');
          }
        },
      },
      el('div', { className: 'field' }, el('label', { for: 'blk-ip', text: 'Blokir IP / CIDR dari semua situs NPM' }), el('input', { id: 'blk-ip', name: 'ipAddress', type: 'text', required: true })),
      el('button', { type: 'submit', className: 'btn-danger', text: 'Blokir dari website' })
    );

    const blockTable = createResponsiveTable({
      caption: 'Daftar IP penyerang yang diblokir',
      columns: [
        { label: 'IP Address', render: (b) => el('span', { className: 'mono', text: b.ip_address }) },
        { label: 'Alasan', key: 'reason' },
        { label: 'Scope', key: 'scope' },
        { label: 'Status', render: (b) => statusBadge(b.active ? 'active' : 'resolved') },
        { label: 'Dibuat', render: (b) => `${b.created_by} • ${formatTime(b.created_at)}` },
        {
          label: 'Aksi',
          render: (b) =>
            b.active
              ? el('button', {
                  type: 'button',
                  className: 'btn-secondary btn-sm',
                  text: 'Buka Blokir',
                  onClick: async () => {
                    const ok = await ctx.confirmAction(`Buka blokir IP ${b.ip_address}?`);
                    if (!ok) return;
                    await apiFetch(`/api/blocked-ips/${b.id}`, { method: 'DELETE' });
                    ctx.showToast(`Blokir IP ${b.ip_address} dibuka`, 'ok');
                    loadContent();
                  },
                })
              : el('span', { className: 'muted', text: `Dibuka oleh ${b.unblocked_by || '-'}` }),
        },
      ],
      rows: blockedIps,
    });

    clearAndAppend(
      listWrap,
      filterForm,
      el('section', { className: 'card' },
        el('h2', { text: `Daftar Insiden & Kerentanan (${alerts.length})` }),
        el('p', { className: 'muted', text: 'Pengiriman form laporan yang berhasil tidak dianggap serangan hanya karena isi query mirip payload. Log Nginx tidak menyimpan isi form atau identitas akun pada website lain, jadi penilaian ini menunjukkan pola permintaan, bukan memastikan niat orang.' }),
        alertsTable
      ),
      el('section', { className: 'card' }, el('h2', { text: 'Firewall & Nginx IP Blocklist' }), blockForm, blockTable)
    );
  }

  clearAndAppend(root, listWrap);
  await loadContent();
}
