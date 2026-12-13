import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, statusBadge } from '../dom.js';

export async function renderInfraView(root, ctx) {
  const [dockerData, appsData, hostData] = await Promise.all([
    apiFetch('/api/docker/containers'),
    apiFetch('/api/apps/scan'),
    apiFetch('/api/host/metrics'),
  ]);

  // Accessible Tabs (following modern-web-guidance tabs pattern)
  const tabDefs = [
    { id: 'tab-docker', label: `Docker Containers (${(dockerData.containers || []).length})` },
    { id: 'tab-apps', label: `Aplikasi npm / Django (${(appsData.apps || []).length})` },
    { id: 'tab-host', label: 'Host, Port & Firewall SSH' },
  ];

  let activeTab = 'tab-docker';
  const tabButtons = tabDefs.map((t, idx) =>
    el('button', {
      type: 'button',
      id: t.id,
      role: 'tab',
      'aria-selected': String(idx === 0),
      tabindex: idx === 0 ? '0' : '-1',
      text: t.label,
      onClick: () => selectTab(t.id),
      onKeydown: (e) => {
        const currentIdx = tabDefs.findIndex((x) => x.id === activeTab);
        let nextIdx = currentIdx;
        if (e.key === 'ArrowRight') nextIdx = (currentIdx + 1) % tabDefs.length;
        else if (e.key === 'ArrowLeft') nextIdx = (currentIdx - 1 + tabDefs.length) % tabDefs.length;
        else return;
        e.preventDefault();
        tabButtons[nextIdx].focus();
        selectTab(tabDefs[nextIdx].id);
      },
    })
  );

  const tabPanels = new Map();

  function selectTab(tabId) {
    activeTab = tabId;
    for (const btn of tabButtons) {
      const sel = btn.id === tabId;
      btn.setAttribute('aria-selected', String(sel));
      btn.setAttribute('tabindex', sel ? '0' : '-1');
    }
    for (const [id, panel] of tabPanels.entries()) {
      if (id === tabId) {
        panel.removeAttribute('hidden');
      } else {
        panel.setAttribute('hidden', 'until-found');
      }
    }
  }

  // Panel 1: Docker
  const dockerContent = dockerData.connected
    ? createResponsiveTable({
        caption: 'Daftar container Docker dan status keamanan',
        columns: [
          { label: 'Container', render: (c) => el('div', {}, el('strong', { text: c.name }), el('div', { className: 'muted mono', text: c.image })) },
          { label: 'Status', render: (c) => statusBadge(c.state) },
          { label: 'CPU / RAM', render: (c) => `${c.cpuPercent ?? '-'}% / ${c.memUsageMb ?? '-'} MB` },
          { label: 'Restart', render: (c) => `${c.restartCount}x${c.oomKilled ? ' (OOM)' : ''}` },
          { label: 'Ports & Network', render: (c) => el('span', { className: 'mono', text: (c.ports || []).join(', ') || (c.networks || []).join(', ') || '-' }) },
          {
            label: 'Kontrol',
            render: (c) =>
              el(
                'div',
                { className: 'btn-row' },
                el('button', {
                  type: 'button',
                  className: 'btn-secondary btn-sm',
                  text: 'Log',
                  onClick: async () => {
                    const lRes = await apiFetch(`/api/docker/containers/${encodeURIComponent(c.name)}/logs?tail=150`);
                    ctx.openLogsDialog(`Log Container: ${c.name}`, lRes.logs);
                  },
                }),
                el('button', {
                  type: 'button',
                  className: 'btn-secondary btn-sm',
                  text: 'Env (Masked)',
                  onClick: () => ctx.openLogsDialog(`Detail & Env Aman: ${c.name}`, JSON.stringify({ mounts: c.mounts, env: c.envMasked, findings: c.findings }, null, 2)),
                }),
                el('button', {
                  type: 'button',
                  className: 'btn-primary btn-sm',
                  text: 'Restart',
                  onClick: async () => {
                    const ok = await ctx.confirmAction(`Restart container "${c.name}"?`);
                    if (!ok) return;
                    const res = await apiFetch(`/api/docker/containers/${encodeURIComponent(c.name)}/action`, { method: 'POST', body: { action: 'restart' } });
                    ctx.showToast(res.message, 'ok');
                    ctx.navigateTo('infra');
                  },
                }),
                c.running
                  ? el('button', {
                      type: 'button',
                      className: 'btn-danger-outline btn-sm',
                      text: 'Stop',
                      onClick: async () => {
                        const ok = await ctx.confirmAction(`Hentikan container "${c.name}"? Website terkait dapat mati.`);
                        if (!ok) return;
                        const res = await apiFetch(`/api/docker/containers/${encodeURIComponent(c.name)}/action`, { method: 'POST', body: { action: 'stop' } });
                        ctx.showToast(res.message, 'warn');
                        ctx.navigateTo('infra');
                      },
                    })
                  : el('button', {
                      type: 'button',
                      className: 'btn-secondary btn-sm',
                      text: 'Start',
                      onClick: async () => {
                        const res = await apiFetch(`/api/docker/containers/${encodeURIComponent(c.name)}/action`, { method: 'POST', body: { action: 'start' } });
                        ctx.showToast(res.message, 'ok');
                        ctx.navigateTo('infra');
                      },
                    })
              ),
          },
        ],
        rows: dockerData.containers || [],
      })
    : el('div', { className: 'alert-banner warn' }, el('strong', { text: 'Docker Engine belum terhubung pada node aktif' }), el('p', { text: dockerData.reason }));

  const dockerPanel = el('div', { role: 'tabpanel', 'aria-labelledby': 'tab-docker' }, el('div', { className: 'tabpanel-inner card' }, dockerContent));
  dockerPanel.addEventListener('beforematch', () => selectTab('tab-docker'));
  tabPanels.set('tab-docker', dockerPanel);

  // Panel 2: Apps / npm / Django
  const appsContent = appsData.scanned
    ? createResponsiveTable({
        caption: 'Audit keamanan aplikasi Node.js npm dan Django',
        columns: [
          { label: 'Aplikasi', render: (a) => el('div', {}, el('strong', { text: a.name }), el('div', { className: 'muted mono', text: a.path })) },
          { label: 'Stack', render: (a) => (a.stacks || []).join(', ') || 'Umum' },
          { label: 'Izin .env', render: (a) => (a.envExposedMode ? `chmod ${a.envExposedMode}` : 'Tidak ada / Tersembunyi') },
          { label: 'Audit npm', render: (a) => (a.npmAudit ? `Crit:${a.npmAudit.critical || 0} High:${a.npmAudit.high || 0}` : '-') },
          { label: 'Temuan', render: (a) => `${(a.findings || []).length} isu` },
        ],
        rows: appsData.apps || [],
      })
    : el('div', { className: 'alert-banner warn', text: appsData.reason });

  const appsPanel = el('div', { role: 'tabpanel', 'aria-labelledby': 'tab-apps', hidden: 'until-found' }, el('div', { className: 'tabpanel-inner card' }, appsContent));
  appsPanel.addEventListener('beforematch', () => selectTab('tab-apps'));
  tabPanels.set('tab-apps', appsPanel);

  // Panel 3: Host & Firewall
  const portsTable = createResponsiveTable({
    caption: 'Port jaringan yang sedang terbuka di server',
    columns: [
      { label: 'Protokol', key: 'proto' },
      { label: 'State', key: 'state' },
      { label: 'Alamat Lokal:Port', render: (p) => el('span', { className: 'mono', text: p.local }) },
    ],
    rows: hostData.listeningPorts || [],
  });

  const sshTable = createResponsiveTable({
    caption: 'Percobaan gagal login SSH terbaru',
    columns: [
      { label: 'IP Sumber', render: (s) => el('span', { className: 'mono', text: s.ip }) },
      { label: 'Jumlah Gagal', key: 'count' },
      {
        label: 'Aksi',
        render: (s) =>
          el('button', {
            type: 'button',
            className: 'btn-danger btn-sm',
            text: 'Blokir IP',
            onClick: async () => {
              await apiFetch('/api/blocked-ips', { method: 'POST', body: { ipAddress: s.ip, scope: 'firewall' } });
              ctx.showToast(`IP ${s.ip} diblokir`, 'ok');
            },
          }),
      },
    ],
    rows: hostData.sshFailedIps || [],
  });

  const hostPanel = el(
    'div',
    { role: 'tabpanel', 'aria-labelledby': 'tab-host', hidden: 'until-found' },
    el(
      'div',
      { className: 'tabpanel-inner' },
      el(
        'div',
        { className: 'kpi-grid' },
        el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Host & OS' }), el('strong', { text: hostData.hostname }), el('span', { className: 'muted', text: hostData.platform })),
        el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Memori RAM' }), el('strong', { text: hostData.memPercent !== null ? `${hostData.memPercent}% (${hostData.memUsedMb}/${hostData.memTotalMb} MB)` : '-' })),
        el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Disk Root (/)' }), el('strong', { text: hostData.diskUsedPercent !== null ? `${hostData.diskUsedPercent}% (Sisa ${hostData.diskAvailGb} GB)` : '-' })),
        el('article', { className: 'card' }, el('span', { className: 'muted', text: 'UFW / Fail2ban' }), el('strong', { text: `UFW: ${hostData.ufwStatus} • Fail2ban: ${hostData.fail2banStatus}` }))
      ),
      el('div', { className: 'two-col' }, el('section', { className: 'card' }, el('h3', { text: 'Port Terbuka (ss -tuln)' }), portsTable), el('section', { className: 'card' }, el('h3', { text: 'Brute Force SSH (auth.log)' }), sshTable))
    )
  );
  hostPanel.addEventListener('beforematch', () => selectTab('tab-host'));
  tabPanels.set('tab-host', hostPanel);

  clearAndAppend(
    root,
    el('div', { className: 'tablist', role: 'tablist', 'aria-label': 'Bagian Infrastruktur' }, tabButtons),
    dockerPanel,
    appsPanel,
    hostPanel
  );
}
