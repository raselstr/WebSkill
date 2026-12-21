import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, statusBadge, formatTime } from '../dom.js';

export async function renderSettingsView(root, ctx) {
  const isAdmin = ctx.appState.user?.role === 'admin';
  const requests = [
    apiFetch('/api/nodes'),
    apiFetch('/api/audit-logs'),
    apiFetch('/api/audit-logs/verify'),
    apiFetch('/api/playbooks'),
  ];
  if (isAdmin) requests.push(apiFetch('/api/users'));

  const [nodesRes, logsRes, integrity, trustSettings, usersRes] = await Promise.all(requests);
  const { nodes } = nodesRes;
  const { logs } = logsRes;

  const trustedIpForm = isAdmin ? el(
    'form',
    {
      className: 'card',
      onSubmit: async (e) => {
        e.preventDefault();
        const ips = String(new FormData(e.currentTarget).get('allowlist') || '')
          .split(/[\s,]+/)
          .map((value) => value.trim())
          .filter(Boolean);
        try {
          await apiFetch('/api/settings/allowlist', { method: 'PUT', body: { allowlist: ips } });
          ctx.showToast('Daftar IP aman berhasil disimpan.', 'ok');
          ctx.navigateTo('settings');
        } catch (err) {
          ctx.showToast(err.message, 'danger');
        }
      },
    },
    el('h2', { text: 'IP yang dianggap aman' }),
    el('p', { text: 'Alamat di sini tidak akan memicu peringatan ancaman saat log server diperiksa, dan tidak bisa diblokir oleh tindakan otomatis.' }),
    el('p', { className: 'muted', text: 'Masukkan satu IP atau jaringan per baris. Contoh: 192.168.66.235. Localhost sudah aman otomatis.' }),
    el('div', { className: 'field' },
      el('label', { for: 'trusted-ip-list', text: 'Daftar IP aman' }),
      el('textarea', { id: 'trusted-ip-list', name: 'allowlist', rows: 4, text: (trustSettings.allowlist || []).join('\n'), 'aria-describedby': 'trusted-ip-help' }),
      el('span', { id: 'trusted-ip-help', className: 'hint', text: 'Bisa juga menggunakan jaringan, misalnya 192.168.66.0/24. Pisahkan dengan baris baru atau koma.' })
    ),
    el('button', { type: 'submit', className: 'btn-primary', text: 'Simpan IP aman' })
  ) : null;

  // Tri-state Theme Preference (following modern-web-guidance dark-mode-toggle)
  const storedTheme = localStorage.getItem('aegis-color-scheme') || 'system';
  const sysDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const themeCard = el(
    'section',
    { className: 'card' },
    el('h2', { text: 'Preferensi Tema Tampilan' }),
    el(
      'div',
      { className: 'btn-row' },
      [
        ['system', `Ikuti Sistem (Saat ini: ${sysDark ? 'Gelap' : 'Terang'})`],
        ['light', 'Mode Terang'],
        ['dark', 'Mode Gelap'],
      ].map(([val, label]) =>
        el('button', {
          type: 'button',
          className: storedTheme === val ? 'btn-primary' : 'btn-secondary',
          text: label,
          onClick: () => {
            ctx.setThemePreference(val);
            ctx.navigateTo('settings');
          },
        })
      )
    )
  );

  // 2FA TOTP Card
  const totpSetupArea = el('div', { hidden: true, className: 'alert-banner ok' });
  const disableTotpForm = el(
    'form',
    {
      hidden: true,
      className: 'form-grid',
      onSubmit: async (e) => {
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        try {
          await apiFetch('/api/auth/totp/disable', { method: 'POST', body: { password: fd.get('password') } });
          ctx.appState.user.totpEnabled = false;
          ctx.showToast('2FA dinonaktifkan', 'warn');
          ctx.navigateTo('settings');
        } catch (err) {
          ctx.showToast(err.message, 'danger');
        }
      },
    },
    el('div', { className: 'field' }, el('label', { for: 'totp-dis-pw', text: 'Konfirmasi Password Anda' }), el('input', { id: 'totp-dis-pw', name: 'password', type: 'password', autocomplete: 'current-password', required: true })),
    el('button', { type: 'submit', className: 'btn-danger', text: 'Konfirmasi Nonaktifkan 2FA' })
  );

  const twoFaCard = el(
    'section',
    { className: 'card' },
    el('div', { className: 'card-header' }, el('h2', { text: 'Keamanan Akun & 2FA (TOTP RFC 6238)' }), statusBadge(ctx.appState.user?.totpEnabled ? 'active' : 'pending')),
    el(
      'div',
      { className: 'btn-row' },
      !ctx.appState.user?.totpEnabled
        ? el('button', {
            type: 'button',
            className: 'btn-primary',
            text: 'Aktifkan 2FA TOTP',
            onClick: async () => {
              const res = await apiFetch('/api/auth/totp/setup', { method: 'POST' });
              totpSetupArea.hidden = false;
              const verifyForm = el(
                'form',
                {
                  className: 'form-grid',
                  onSubmit: async (e) => {
                    e.preventDefault();
                    const fd = new FormData(e.currentTarget);
                    await apiFetch('/api/auth/totp/enable', { method: 'POST', body: { totpCode: fd.get('totpCode') } });
                    ctx.appState.user.totpEnabled = true;
                    ctx.showToast('2FA TOTP berhasil diaktifkan!', 'ok');
                    ctx.navigateTo('settings');
                  },
                },
                el('div', { className: 'field' }, el('label', { for: 'totp-ver', text: 'Masukkan Kode 6 Digit dari Aplikasi Authenticator' }), el('input', { id: 'totp-ver', name: 'totpCode', type: 'text', inputmode: 'numeric', pattern: '\\d{6}', required: true })),
                el('button', { type: 'submit', className: 'btn-primary', text: 'Verifikasi & Aktifkan 2FA' })
              );
              clearAndAppend(
                totpSetupArea,
                el('strong', { text: 'Di Google Authenticator, tekan + lalu pilih “Pindai kode QR”:' }),
                el('img', { className: 'totp-qr', src: res.qrCodeDataUrl, alt: 'QR code setup 2FA AegisWeb' }),
                el('span', { className: 'muted', text: 'Jika halaman ini dibuka di ponsel yang sama, kamera tidak dapat memindai layarnya. Pilih “Masukkan kunci penyiapan” di Google Authenticator, beri nama akun, tempel secret Base32, lalu pilih “Berbasis waktu”.' }),
                el('code', { text: res.secret }),
                el('button', { type: 'button', className: 'btn-secondary btn-sm', text: 'Salin secret untuk input manual', onClick: async () => {
                  try { await navigator.clipboard.writeText(res.secret); ctx.showToast('Secret disalin. Tempel hanya di aplikasi authenticator Anda.', 'ok'); }
                  catch { ctx.showToast('Clipboard tidak tersedia; pilih secret lalu salin manual.', 'warn'); }
                } }),
                el('p', { className: 'hint', text: 'QR berisi secret autentikator akun Anda. Jangan bagikan atau kirimkan gambar ini kepada orang lain.' }),
                verifyForm
              );
            },
          })
        : el('button', {
            type: 'button',
            className: 'btn-danger-outline',
            text: 'Nonaktifkan 2FA',
            onClick: () => {
              disableTotpForm.hidden = !disableTotpForm.hidden;
            },
          })
    ),
    totpSetupArea,
    disableTotpForm
  );

  // Server Nodes Manager (Local / Remote SSH)
  const addNodeForm = isAdmin
    ? el(
        'form',
        {
          className: 'form-grid',
          onSubmit: async (e) => {
            e.preventDefault();
            const fd = new FormData(e.currentTarget);
            try {
              await apiFetch('/api/nodes', {
                method: 'POST',
                body: {
                  name: fd.get('name'),
                  mode: fd.get('mode'),
                  host: fd.get('host'),
                  sshPort: Number(fd.get('sshPort')),
                  sshUser: fd.get('sshUser'),
                  sshKeyPath: fd.get('sshKeyPath'),
                  npmDataDir: fd.get('npmDataDir'),
                  appsRoot: fd.get('appsRoot'),
                },
              });
              ctx.showToast('Server Node ditambahkan', 'ok');
              ctx.navigateTo('settings');
            } catch (err) {
              ctx.showToast(err.message, 'danger');
            }
          },
        },
        el('div', { className: 'field' }, el('label', { for: 'nd-name', text: 'Nama Server Node' }), el('input', { id: 'nd-name', name: 'name', type: 'text', required: true })),
        el('div', { className: 'field' }, el('label', { for: 'nd-mode', text: 'Mode' }), el('select', { id: 'nd-mode', name: 'mode' }, el('option', { value: 'ssh', text: 'Remote SSH' }), el('option', { value: 'local', text: 'Local' }))),
        el('div', { className: 'field' }, el('label', { for: 'nd-host', text: 'IP Publik / Hostname' }), el('input', { id: 'nd-host', name: 'host', type: 'text', required: true })),
        el('div', { className: 'field' }, el('label', { for: 'nd-port', text: 'Port SSH' }), el('input', { id: 'nd-port', name: 'sshPort', type: 'number', value: '22' })),
        el('div', { className: 'field' }, el('label', { for: 'nd-user', text: 'User SSH' }), el('input', { id: 'nd-user', name: 'sshUser', type: 'text', value: 'serverbkad' })),
        el('div', { className: 'field' }, el('label', { for: 'nd-key', text: 'Path Private Key SSH' }), el('input', { id: 'nd-key', name: 'sshKeyPath', type: 'text' })),
        el('div', { className: 'field' }, el('label', { for: 'nd-npm', text: 'Dir NPM Data' }), el('input', { id: 'nd-npm', name: 'npmDataDir', type: 'text', value: '/srv/docker/infra/npm/data' })),
        el('div', { className: 'field' }, el('label', { for: 'nd-apps', text: 'Dir Apps' }), el('input', { id: 'nd-apps', name: 'appsRoot', type: 'text', value: '/srv/docker/apps' })),
        el('button', { type: 'submit', className: 'btn-primary', text: 'Tambah Node' })
      )
    : null;

  const nodesTable = createResponsiveTable({
    caption: 'Daftar server node yang dimonitor',
    columns: [
      { label: 'Node', render: (n) => `${n.name}${n.is_default ? ' (Aktif)' : ''}` },
      { label: 'Mode / Host', render: (n) => el('span', { className: 'mono', text: `${n.mode}: ${n.ssh_user ? `${n.ssh_user}@` : ''}${n.host}:${n.ssh_port}` }) },
      { label: 'Status', render: (n) => statusBadge(n.status) },
      {
        label: 'Aksi',
        render: (n) =>
          el(
            'div',
            { className: 'btn-row' },
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: 'Uji Koneksi',
              onClick: async () => {
                const res = await apiFetch(`/api/nodes/${n.id}/test`, { method: 'POST' });
                ctx.showToast(res.ok ? `Terhubung: ${res.output}` : `Gagal: ${res.error}`, res.ok ? 'ok' : 'danger');
                ctx.navigateTo('settings');
              },
            }),
            isAdmin && !n.is_default
              ? el('button', {
                  type: 'button',
                  className: 'btn-primary btn-sm',
                  text: 'Jadikan Aktif',
                  onClick: async () => {
                    await apiFetch(`/api/nodes/${n.id}/activate`, { method: 'POST' });
                    ctx.navigateTo('settings');
                  },
                })
              : null
          ),
      },
    ],
    rows: nodes,
  });

  // RBAC Users Card (Admin only)
  const usersCard = isAdmin
    ? el(
        'section',
        { className: 'card' },
        el('h2', { text: 'Manajemen Pengguna & RBAC' }),
        el(
          'form',
          {
            className: 'form-grid',
            onSubmit: async (e) => {
              e.preventDefault();
              const fd = new FormData(e.currentTarget);
              try {
                await apiFetch('/api/users', {
                  method: 'POST',
                  body: { username: fd.get('username'), displayName: fd.get('displayName'), password: fd.get('password'), role: fd.get('role') },
                });
                ctx.showToast('User baru dibuat', 'ok');
                ctx.navigateTo('settings');
              } catch (err) {
                ctx.showToast(err.message, 'danger');
              }
            },
          },
          el('div', { className: 'field' }, el('label', { for: 'u-name', text: 'Username' }), el('input', { id: 'u-name', name: 'username', type: 'text', required: true })),
          el('div', { className: 'field' }, el('label', { for: 'u-disp', text: 'Nama' }), el('input', { id: 'u-disp', name: 'displayName', type: 'text', required: true })),
          el('div', { className: 'field' }, el('label', { for: 'u-pw', text: 'Password' }), el('input', { id: 'u-pw', name: 'password', type: 'password', autocomplete: 'new-password', required: true })),
          el('div', { className: 'field' }, el('label', { for: 'u-role', text: 'Role' }), el('select', { id: 'u-role', name: 'role' }, el('option', { value: 'operator', text: 'Operator' }), el('option', { value: 'auditor', text: 'Auditor (Read-Only)' }), el('option', { value: 'admin', text: 'Admin' }))),
          el('button', { type: 'submit', className: 'btn-primary', text: 'Tambah User' })
        ),
        createResponsiveTable({
          caption: 'Daftar akun operator AegisWeb',
          columns: [
            { label: 'Username', key: 'username' },
            { label: 'Role', key: 'role' },
            { label: '2FA', render: (u) => (u.totp_enabled ? 'Aktif' : 'Nonaktif') },
            { label: 'Login Terakhir', render: (u) => formatTime(u.last_login_at) },
            {
              label: 'Aksi',
              render: (u) =>
                u.id !== ctx.appState.user.id
                  ? el('button', {
                      type: 'button',
                      className: 'btn-danger-outline btn-sm',
                      text: 'Hapus',
                      onClick: async () => {
                        const ok = await ctx.confirmAction(`Hapus user "${u.username}"?`);
                        if (!ok) return;
                        await apiFetch(`/api/users/${u.id}`, { method: 'DELETE' });
                        ctx.navigateTo('settings');
                      },
                    })
                  : el('span', { className: 'muted', text: 'Anda' }),
            },
          ],
          rows: usersRes?.users || [],
        })
      )
    : null;

  // Tamper-Evident Audit Log Card
  const auditCard = el(
    'section',
    { className: 'card' },
    el(
      'div',
      { className: 'card-header' },
      el('h2', { text: 'Audit Log Berantai Kriptografis (SHA-256 Chain)' }),
      el('span', {
        className: `badge ${integrity.valid ? 'ok' : 'critical'}`,
        text: integrity.valid ? `Integritas Valid (${integrity.total} entri)` : `RUSAK di seq #${integrity.brokenAtSeq}`,
      })
    ),
    createResponsiveTable({
      caption: 'Catatan audit keamanan tidak dapat diubah diam-diam',
      columns: [
        { label: 'Seq', key: 'seq' },
        { label: 'Aktor', render: (l) => `${l.actor_username} (${l.actor_role})` },
        { label: 'Aksi', key: 'action' },
        { label: 'Target', render: (l) => `${l.target_type}:${l.target_id}` },
        { label: 'Status', render: (l) => statusBadge(l.status) },
        { label: 'Hash', render: (l) => el('span', { className: 'mono', text: l.entry_hash.slice(0, 14) + '...' }) },
        { label: 'Waktu', render: (l) => formatTime(l.created_at) },
      ],
      rows: logs,
    })
  );

  clearAndAppend(
    root,
    themeCard,
    twoFaCard,
    trustedIpForm,
    el('section', { className: 'card' }, el('h2', { text: 'Server Nodes (Lokal & Remote SSH)' }), addNodeForm, nodesTable),
    usersCard,
    auditCard
  );
}
