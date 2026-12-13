import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, statusBadge, formatTime } from '../dom.js';

export async function renderWebsitesView(root, ctx) {
  const [{ websites }, nginxData] = await Promise.all([
    apiFetch('/api/websites'),
    apiFetch('/api/nginx/overview'),
  ]);

  const addForm = el(
    'form',
    {
      className: 'card',
      onSubmit: async (e) => {
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        try {
          await apiFetch('/api/websites', {
            method: 'POST',
            body: {
              name: fd.get('name'),
              url: fd.get('url'),
              containerName: fd.get('containerName'),
              appType: fd.get('appType'),
            },
          });
          ctx.showToast('Website berhasil ditambahkan dan langsung diuji!', 'ok');
          ctx.navigateTo('websites');
        } catch (err) {
          ctx.showToast(err.message, 'danger');
        }
      },
    },
    el('h2', { text: 'Tambah & Pantau Website Baru' }),
    el(
      'div',
      { className: 'form-grid' },
      el('div', { className: 'field' }, el('label', { for: 'ws-name', text: 'Nama Website' }), el('input', { id: 'ws-name', name: 'name', type: 'text', required: true })),
      el('div', { className: 'field' }, el('label', { for: 'ws-url', text: 'URL (http/https)' }), el('input', { id: 'ws-url', name: 'url', type: 'url', required: true })),
      el('div', { className: 'field' }, el('label', { for: 'ws-container', text: 'Nama Container Docker (opsional)' }), el('input', { id: 'ws-container', name: 'containerName', type: 'text' })),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'ws-type', text: 'Tipe Stack' }),
        el(
          'select',
          { id: 'ws-type', name: 'appType' },
          el('option', { value: 'web', text: 'Web App' }),
          el('option', { value: 'django', text: 'Django / Python' }),
          el('option', { value: 'nodejs', text: 'Node.js / npm' }),
          el('option', { value: 'api', text: 'REST / API Service' })
        )
      )
    ),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn-primary', text: 'Simpan & Uji Koneksi' }))
  );

  const sitesTable = createResponsiveTable({
    caption: 'Daftar website yang dimonitor',
    columns: [
      { label: 'Website', render: (w) => el('div', {}, el('strong', { text: w.name }), el('div', { className: 'muted mono', text: w.url })) },
      { label: 'Status', render: (w) => statusBadge(w.last_status) },
      { label: 'HTTP / Latensi', render: (w) => `${w.last_http_code || '-'} / ${w.last_latency_ms ? `${w.last_latency_ms} ms` : '-'}` },
      { label: 'SSL Expired', render: (w) => (w.ssl_expires_at ? formatTime(w.ssl_expires_at) : 'HTTP / N/A') },
      { label: 'Skor Header', render: (w) => `${w.security_headers_score ?? 0}/100` },
      { label: 'Container', key: 'container_name' },
      {
        label: 'Kontrol',
        render: (w) =>
          el(
            'div',
            { className: 'btn-row' },
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: 'Cek Ulang',
              onClick: async () => {
                await apiFetch(`/api/websites/${w.id}/probe`, { method: 'POST' });
                ctx.showToast(`Probe ${w.name} selesai`, 'ok');
                ctx.navigateTo('websites');
              },
            }),
            w.container_name
              ? el('button', {
                  type: 'button',
                  className: 'btn-secondary btn-sm',
                  text: 'Restart Container',
                  onClick: async () => {
                    const ok = await ctx.confirmAction(`Restart container ${w.container_name}?`);
                    if (!ok) return;
                    const res = await apiFetch(`/api/docker/containers/${encodeURIComponent(w.container_name)}/action`, {
                      method: 'POST',
                      body: { action: 'restart' },
                    });
                    ctx.showToast(res.message, 'ok');
                  },
                })
              : null,
            el('button', {
              type: 'button',
              className: 'btn-danger-outline btn-sm',
              text: 'Hapus',
              onClick: async () => {
                const ok = await ctx.confirmAction(`Hapus website "${w.name}" dari daftar pantauan?`);
                if (!ok) return;
                await apiFetch(`/api/websites/${w.id}`, { method: 'DELETE' });
                ctx.showToast('Website dihapus', 'ok');
                ctx.navigateTo('websites');
              },
            })
          ),
      },
    ],
    rows: websites,
  });

  const npmTable = createResponsiveTable({
    caption: 'Proxy Hosts Nginx Proxy Manager dan Nginx',
    columns: [
      { label: 'Domain', render: (p) => (p.domains || []).join(', ') || '-' },
      { label: 'Target Backend', key: 'forwardTarget' },
      { label: 'SSL', render: (p) => (p.sslEnabled ? 'Aktif' : 'Tidak') },
      { label: 'Block Exploits', render: (p) => (p.blockExploits ? 'Aktif' : 'Belum') },
      { label: 'Status', render: (p) => statusBadge(p.enabled ? 'active' : 'exited') },
    ],
    rows: nginxData.proxyHosts || [],
  });

  const nginxCard = el(
    'section',
    { className: 'card' },
    el(
      'div',
      { className: 'card-header' },
      el('h2', { text: 'Nginx Proxy Manager (NPM) & Hardening Keamanan' }),
      el(
        'div',
        { className: 'btn-row' },
        el('button', {
          type: 'button',
          className: 'btn-secondary',
          text: 'Auto-Import Website dari NPM',
          onClick: async () => {
            const res = await apiFetch('/api/websites/discover', { method: 'POST' });
            ctx.showToast(`Selesai: ${res.added} website baru diimpor dari ${res.proxyHostsFound} Proxy Host NPM.`, 'ok');
            ctx.navigateTo('websites');
          },
        }),
        el('button', {
          type: 'button',
          className: 'btn-secondary',
          text: 'Lihat Snippet Keamanan Nginx',
          onClick: () => ctx.openLogsDialog('aegis-security.conf (Snippet Hardening Nginx)', nginxData.securitySnippet),
        }),
        el('button', {
          type: 'button',
          className: 'btn-primary',
          text: 'Terapkan Hardening & Reload Nginx',
          onClick: async () => {
            const ok = await ctx.confirmAction('Perubahan langsung: AegisWeb akan menulis snippet, menguji konfigurasi, lalu memuat ulang Nginx. Koneksi dapat tersambung ulang. Jika pengujian gagal, perubahan harus dibatalkan. Lanjutkan?');
            if (!ok) return;
            try {
              const res = await apiFetch('/api/nginx/harden', { method: 'POST', body: { dryRun: false } });
              ctx.showToast(res.outputText, res.status === 'success' ? 'ok' : 'warn');
            } catch (err) {
              ctx.showToast(err.message, 'danger');
            }
          },
        })
      )
    ),
    el('p', { className: 'muted', text: `Sumber log terdeteksi: ${(nginxData.logSources || []).length} file • Peringatan log terbaru: ${nginxData.detectedAlertCount}` }),
    npmTable
  );

  clearAndAppend(root, addForm, el('section', { className: 'card' }, el('h2', { text: 'Daftar Website Terdaftar' }), sitesTable), nginxCard);
}
