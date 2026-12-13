import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, statusBadge, formatTime } from '../dom.js';

export async function renderWebsitesView(root, ctx) {
  const [{ websites }, nginxData] = await Promise.all([
    apiFetch('/api/websites'),
    apiFetch('/api/nginx/overview'),
  ]);
  const monitoredSites = websites.filter((w) => Boolean(w.enabled));
  const siteIssues = monitoredSites.filter((w) => ['down', 'degraded'].includes(w.last_status));
  const unavailableSites = siteIssues.filter((w) => w.last_status === 'down');
  const uncheckedSites = monitoredSites.filter((w) => !['healthy', 'down', 'degraded'].includes(w.last_status));
  const availabilityCard = el(
    'section',
    { className: `alert-banner ${unavailableSites.length ? 'critical' : siteIssues.length || uncheckedSites.length || !monitoredSites.length ? 'warn' : 'ok'}`, role: unavailableSites.length ? 'alert' : 'status', 'aria-live': unavailableSites.length ? 'assertive' : 'polite' },
    el('strong', {
      text: !monitoredSites.length
        ? 'Belum ada website aktif yang dipantau'
        : siteIssues.length === monitoredSites.length
          ? `Semua ${monitoredSites.length} website yang dipantau mengalami kendala`
          : siteIssues.length
            ? `${siteIssues.length} dari ${monitoredSites.length} website perlu diperiksa`
            : uncheckedSites.length
              ? `${uncheckedSites.length} website menunggu pengecekan pertama`
              : `Semua ${monitoredSites.length} website yang dipantau merespons`,
    }),
    siteIssues.length
      ? el('ul', {}, siteIssues.map((w) => el('li', {
          text: `${w.name}: ${w.last_status === 'down' ? 'tidak dapat diakses' : 'merespons dengan kendala'}${w.last_http_code ? ` (HTTP ${w.last_http_code})` : w.last_error ? ` (${w.last_error})` : ''}`,
        })))
      : el('p', { text: uncheckedSites.length
        ? 'Gunakan “Cek Ulang” atau “Scan Sekarang” untuk menjalankan pemeriksaan pertama.'
        : 'Status diperbarui otomatis oleh pemantau. Jika website baru saja pulih, gunakan “Cek Ulang” untuk memastikan.' })
  );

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
      { label: 'Diagnosis / Terakhir Dicek', render: (w) => el('div', {}, el('span', { text: w.last_error || (w.last_status === 'healthy' ? 'Respons normal' : w.last_status === 'degraded' ? `HTTP ${w.last_http_code || '4xx'} perlu diperiksa` : w.last_status === 'pending' ? 'Belum dicek' : '-') }), el('div', { className: 'muted', text: formatTime(w.last_checked_at) })) },
      { label: 'SSL Expired', render: (w) => (w.ssl_expires_at ? formatTime(w.ssl_expires_at) : 'HTTP / N/A') },
      { label: 'Skor Header', render: (w) => `${w.security_headers_score ?? 0}/100` },
      {
        label: 'Container untuk Pemulihan',
        render: (w) => el(
          'form',
          {
            className: 'btn-row',
            onSubmit: async (e) => {
              e.preventDefault();
              const fd = new FormData(e.currentTarget);
              try {
                const res = await apiFetch(`/api/websites/${w.id}/container`, {
                  method: 'PATCH',
                  body: { containerName: fd.get('containerName') },
                });
                const linkMessage = res.containerName ? `Container ${res.containerName} terhubung ke ${w.name}` : `Kaitan container ${w.name} dihapus`;
                const probeMessage = res.probe?.ok
                  ? `Website merespons HTTP ${res.probe.httpCode || 'tanpa kode HTTP'}.`
                  : `Website masih bermasalah: ${res.probe?.error || `HTTP ${res.probe?.httpCode || 'tidak diketahui'}`}.`;
                ctx.showToast(`${linkMessage}. ${probeMessage}`, res.probe?.ok ? 'ok' : 'warn');
                ctx.navigateTo('websites');
              } catch (err) {
                ctx.showToast(err.message, 'danger');
              }
            },
          },
          el('input', { type: 'text', name: 'containerName', value: w.container_name || '', placeholder: 'nama container', 'aria-label': `Container pemulihan untuk ${w.name}` }),
          el('button', { type: 'submit', className: 'btn-secondary btn-sm', text: 'Simpan' })
        ),
      },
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
            w.container_name && !/^(?:aegisweb(?:-local)?|npm|nginx-proxy-manager|postgres|redis|.*-(?:db|database|postgres|redis))$/i.test(w.container_name)
              ? el('button', {
                  type: 'button',
                  className: w.last_status === 'down' ? 'btn-primary btn-sm' : 'btn-secondary btn-sm',
                  text: w.last_status === 'down' ? 'Pulihkan Otomatis' : 'Restart Container',
                  onClick: async (event) => {
                    const actionButton = event.currentTarget;
                    const recovering = w.last_status === 'down';
                    const ok = await ctx.confirmAction(recovering
                      ? `Pulihkan website ${w.name}? AegisWeb akan menguji URL, me-restart container ${w.container_name} bila masih gagal, lalu menguji ulang aksesnya.`
                      : `Restart container ${w.container_name}?`);
                    if (!ok) return;
                    actionButton.disabled = true;
                    try {
                      if (recovering) {
                        const res = await apiFetch(`/api/websites/${w.id}/recover`, { method: 'POST' });
                        const succeeded = res.status === 'success';
                        ctx.showToast(
                          succeeded ? `Pemulihan selesai: ${res.outputText}` : `Website belum pulih: ${res.outputText}`,
                          succeeded ? 'ok' : 'warn'
                        );
                      } else {
                        const res = await apiFetch(`/api/docker/containers/${encodeURIComponent(w.container_name)}/action`, {
                          method: 'POST',
                          body: { action: 'restart' },
                        });
                        ctx.showToast(res.message, 'ok');
                      }
                      ctx.navigateTo('websites');
                    } catch (err) {
                      ctx.showToast(err.message, 'danger');
                    } finally {
                      actionButton.disabled = false;
                    }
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
        ctx.appState?.user?.role === 'admin'
          ? el('a', {
              href: 'https://npm.bkadasahan.dedyn.io/',
              target: '_blank',
              rel: 'noopener noreferrer',
              className: 'btn-primary',
              text: 'Buka Dashboard NPM',
              'aria-label': 'Buka dashboard Nginx Proxy Manager di tab baru',
            })
          : null,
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
    el('p', { className: 'muted', text: 'Dashboard NPM memakai HTTPS dan login NPM. Port admin 81 tetap hanya dapat diakses dari server.' }),
    el('p', { className: 'muted', text: `Sumber log terdeteksi: ${(nginxData.logSources || []).length} file • Peringatan log terbaru: ${nginxData.detectedAlertCount}` }),
    npmTable
  );

  clearAndAppend(root, availabilityCard, addForm, el('section', { className: 'card' }, el('h2', { text: 'Daftar Website Terdaftar' }), sitesTable), nginxCard);
}
