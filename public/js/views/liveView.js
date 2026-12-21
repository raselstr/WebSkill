import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, statusBadge, formatTime } from '../dom.js';

export async function renderLiveView(root, ctx) {
  let stopped = false;
  let loading = false;
  let timer;
  ctx.appState.viewCleanup = () => {
    stopped = true;
    clearInterval(timer);
  };

  async function refresh() {
    if (loading || stopped) return;
    loading = true;
    try {
      const data = await apiFetch('/api/live-status');
      if (stopped) return;
      const latest = data.latestRun;
      const lastAt = latest?.finished_at ? new Date(latest.finished_at).getTime() : 0;
      const isCurrent = lastAt > 0 && Date.now() - lastAt < 120_000;
      const serverStatus = isCurrent && latest.status === 'healthy' ? 'healthy' : isCurrent ? 'degraded' : 'unreachable';
      const healthy = data.websites.filter((site) => site.liveStatus === 'healthy').length;
      const down = data.websites.filter((site) => ['down', 'stale', 'pending'].includes(site.liveStatus)).length;
      const degraded = data.websites.filter((site) => ['degraded', 'inactive'].includes(site.liveStatus)).length;
      const uptime = data.monitoringStartedAt ? Math.max(0, Math.floor((Date.now() - new Date(data.monitoringStartedAt).getTime()) / 1000)) : 0;
      const uptimeText = uptime > 86400 ? `${Math.floor(uptime / 86400)} hari ${Math.floor((uptime % 86400) / 3600)} jam` : `${Math.floor(uptime / 3600)} jam ${Math.floor((uptime % 3600) / 60)} menit`;

      const summary = el('section', { className: 'kpi-grid', 'aria-label': 'Status live 24 jam' },
        el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Status pemantauan' }), el('div', { className: 'kpi-value' }, statusBadge(serverStatus)), el('span', { className: 'muted', text: latest?.finished_at ? `Pemeriksaan terakhir ${formatTime(latest.finished_at)}` : 'Menunggu pemeriksaan pertama' })),
        el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Website sehat' }), el('div', { className: 'kpi-value', text: `${healthy}/${data.websites.length}` }), el('span', { className: 'muted', text: `${degraded} terganggu • ${down} tidak dapat diakses` })),
        el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Pengunjung aktif' }), el('div', { className: 'kpi-value', text: String(data.accessSummary.visitorsOnline) }), el('span', { className: 'muted', text: 'Terlihat dalam 5 menit terakhir' })),
        el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Akses tercatat • 24 jam' }), el('div', { className: 'kpi-value', text: String(data.accessSummary.requests24h) }), el('span', { className: 'muted', text: `${data.accessSummary.uniqueVisitors24h} pengunjung unik • server hidup ${uptimeText}` }))
      );

      const geoNotice = data.geoIp.ready
        ? el('div', { className: 'alert-banner info' }, el('p', { text: 'Lokasi berasal dari DB-IP Lite City lokal dan hanya perkiraan berdasarkan IP; lokasi rumah atau alamat pasti tidak dapat diketahui dari sini.' }))
        : el('div', { className: 'alert-banner warn' }, el('strong', { text: 'Lokasi negara/kota belum aktif' }), el('p', { text: 'Akses tetap dicatat. Pasang database DB-IP Lite City di folder data agar lokasi perkiraan dapat ditampilkan; IP tidak dikirim ke layanan luar.' }));
      const geoAttribution = el('p', { className: 'muted' },
        el('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noreferrer noopener', text: 'IP Geolocation by DB-IP' })
      );

      const websiteTable = createResponsiveTable({
        caption: 'Status website dan hasil pemeriksaan 24 jam terakhir',
        columns: [
          { label: 'Website', render: (site) => el('a', { href: site.url, target: '_blank', rel: 'noreferrer noopener', text: site.name }) },
          { label: 'Status sekarang', render: (site) => statusBadge(site.liveStatus) },
          { label: 'HTTP / Latensi', render: (site) => `${site.last_http_code || '-'} / ${site.last_latency_ms == null ? '-' : `${site.last_latency_ms} ms`}` },
          { label: 'Uptime terpantau • 24 jam', render: (site) => site.uptimePercent24h == null ? 'Belum ada data' : `${site.uptimePercent24h}% (${site.checks24h} pemeriksaan)` },
          { label: 'Pemeriksaan terakhir', render: (site) => formatTime(site.lastChecked24h) },
          { label: 'Keterangan', render: (site) => site.last_error || '-' },
        ],
        rows: data.websites,
      });

      const visitorTable = createResponsiveTable({
        caption: 'Permintaan dari access log AegisWeb dan Nginx dalam 24 jam terakhir',
        columns: [
          { label: 'Waktu', render: (event) => formatTime(event.accessed_at) },
          { label: 'Website yang diakses', render: (event) => el('div', {},
            el('strong', { text: event.website_name || event.asset_name || event.source }),
            el('div', { className: 'muted', text: event.website_url || event.source })
          ) },
          { label: 'IP', render: (event) => el('span', { className: 'mono', text: event.client_ip }) },
          { label: 'Penilaian permintaan', render: (event) => {
            const reportPath = /(?:^|\/)(?:laporan|lapor|reports?|aduan|pengaduan|submissions?|form)(?:\/|$)/i.test(event.path || '');
            const formWrite = reportPath && ['POST', 'PUT', 'PATCH'].includes(String(event.method || '').toUpperCase()) && Number(event.http_status) >= 200 && Number(event.http_status) < 300;
            if (formWrite) return el('span', { className: 'badge ok', text: 'Form laporan berhasil' });
            if ([401, 403].includes(Number(event.http_status))) return el('span', { className: 'badge warn', text: 'Akses ditolak' });
            if (Number(event.http_status) >= 400) return el('span', { className: 'badge neutral', text: 'Respons error' });
            return el('span', { className: 'badge neutral', text: 'Akses web' });
          } },
          { label: 'Akun', render: (event) => event.username || (event.source === 'nginx' ? 'Tidak diketahui dari log' : 'Pengunjung tanpa akun') },
          { label: 'Lokasi perkiraan', render: (event) => [event.city, event.region, event.country].filter(Boolean).join(', ') || (event.source === 'nginx' ? 'GeoIP belum tersedia / jaringan privat' : 'Lokasi belum tersedia') },
          { label: 'Halaman', render: (event) => el('span', { className: 'mono', text: event.path }) },
          { label: 'Status', render: (event) => event.http_status || '-' },
          { label: 'Browser', render: (event) => el('span', { text: event.user_agent || '-' }) },
        ],
        rows: data.visitors,
      });

      const runTable = createResponsiveTable({
        caption: 'Pemeriksaan berkala server dalam 24 jam terakhir',
        columns: [
          { label: 'Selesai', render: (run) => formatTime(run.finished_at) },
          { label: 'Status', render: (run) => statusBadge(run.status) },
          { label: 'Website diperiksa', render: (run) => {
            try { return JSON.parse(run.summary_json).websitesProbed ?? '-'; } catch { return '-'; }
          } },
          { label: 'Pesan', render: (run) => run.error_text || '-' },
        ],
        rows: data.monitorRuns.slice(0, 20),
      });
      let latestDetails = {};
      try { latestDetails = JSON.parse(latest?.summary_json || '{}'); } catch {}
      const connectionCard = el('section', { className: 'card' },
        el('h2', { text: 'Koneksi layanan yang dipantau' }),
        el('div', { className: 'btn-row' },
          el('span', { className: 'badge', text: `Docker: ${latestDetails.dockerConnected ? 'terhubung' : 'belum terhubung'}` }),
          el('span', { className: 'badge', text: `Penyimpanan AegisWeb: ${data.storageDatabase.engine} ${data.storageDatabase.status}` }),
          el('span', { className: 'badge', text: `Database target: ${latestDetails.databasesConnected ?? 0}/${latestDetails.databasesChecked ?? 0} terhubung` }),
          el('span', { className: 'badge', text: `Proxy Nginx/NPM: ${latestDetails.npmProxyHostsCount ?? 0} host ditemukan` }),
          el('span', { className: 'badge', text: `Pemeriksaan: ${latest?.status || 'menunggu'}` })
        ),
        latest?.error_text ? el('p', { className: 'alert-banner critical', text: latest.error_text }) : null
      );

      clearAndAppend(root,
        summary,
        el('p', { className: 'muted', text: `Data diperbarui ${formatTime(data.generatedAt)}. Halaman ini menyegarkan otomatis setiap 10 detik; catatan akses disimpan selama 24 jam.` }),
        geoNotice,
        geoAttribution,
        connectionCard,
        el('section', { className: 'card' }, el('h2', { text: 'Kondisi semua website' }), websiteTable),
        el('section', { className: 'card' }, el('h2', { text: 'Siapa yang mengakses' }), el('p', { className: 'muted', text: 'Identitas akun hanya muncul jika pengunjung masuk ke AegisWeb. Untuk pengunjung website lain, yang tersedia adalah website tujuan, IP, browser, halaman, dan lokasi perkiraan dari access log Nginx/NPM. Jika domain belum bisa dicocokkan, nama Proxy Host akan ditampilkan.' }), visitorTable),
        el('section', { className: 'card' }, el('h2', { text: 'Riwayat pemeriksaan server' }), runTable)
      );
    } catch (err) {
      if (!stopped) clearAndAppend(root, el('div', { className: 'alert-banner critical', role: 'alert' }, el('strong', { text: 'Status live gagal dimuat' }), el('p', { text: err.message })));
    } finally {
      loading = false;
    }
  }

  await refresh();
  timer = setInterval(refresh, 10_000);
}
