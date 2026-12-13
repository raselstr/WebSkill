import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, statusBadge, formatTime } from '../dom.js';

export async function renderPlaybooksView(root, ctx) {
  const [{ globalEnabled, allowlist, playbooks }, { runs }] = await Promise.all([
    apiFetch('/api/playbooks'),
    apiFetch('/api/remediation-runs'),
  ]);

  const masterCard = el(
    'section',
    { className: 'card' },
    el(
      'div',
      { className: 'card-header' },
      el('div', {}, el('h2', { text: 'Mesin Auto-Remediasi (SOAR)' }), el('p', { className: 'muted', text: 'Jika diaktifkan, aturan yang berstatus ON dapat mengubah firewall, database, atau container tanpa menunggu persetujuan saat ancaman terdeteksi.' })),
      el('button', {
        type: 'button',
        className: globalEnabled ? 'btn-danger' : 'btn-primary',
        text: globalEnabled ? 'Matikan Auto-Remediasi Global' : 'Aktifkan Auto-Remediasi Global',
        onClick: async () => {
          const liveCount = playbooks.filter((p) => p.enabled && !p.dry_run).length;
          const detail = !globalEnabled && liveCount
            ? `Ada ${liveCount} aturan aktif dalam mode perubahan langsung. Sistem dapat mengubah firewall, memutus sesi database, atau me-restart container tanpa konfirmasi berikutnya.`
            : 'Aturan dalam mode simulasi hanya mencatat tindakan dan tidak mengubah server.';
          const ok = await ctx.confirmAction(`${globalEnabled ? 'Matikan' : 'Aktifkan'} mesin auto-remediasi?\n\n${detail}`);
          if (!ok) return;
          await apiFetch('/api/playbooks/global', { method: 'PUT', body: { enabled: !globalEnabled } });
          ctx.showToast(`Auto-remediasi global ${!globalEnabled ? 'diaktifkan' : 'dimatikan'}`, 'ok');
          ctx.navigateTo('playbooks');
        },
      })
    ),
    el('div', { className: `alert-banner ${globalEnabled ? 'ok' : 'warn'}`, text: `Status Saat Ini: ${globalEnabled ? 'AKTIF (Playbook yang ON akan dieksekusi otomatis)' : 'NONAKTIF (Hanya deteksi & panduan manual / 1-klik)'}` })
  );

  const pbTable = createResponsiveTable({
    caption: 'Daftar aturan playbook mitigasi otomatis',
    columns: [
      { label: 'Playbook', render: (p) => el('div', {}, el('strong', { text: p.name }), el('div', { className: 'muted', text: p.description })) },
      { label: 'Kategori / Min', render: (p) => `${p.trigger_category} (>=${p.min_severity})` },
      { label: 'Threshold', render: (p) => `${p.threshold_count}x / ${p.window_sec}s` },
      { label: 'Aksi', key: 'action_type' },
      {
        label: 'Mode',
        render: (p) =>
          el('button', {
            type: 'button',
            className: 'btn-secondary btn-sm',
            text: p.dry_run ? 'Dry-Run (Simulasi)' : 'Live Execute',
            onClick: async () => {
              if (p.dry_run) {
                const descriptions = {
                  BLOCK_IP_FIREWALL: 'alamat IP akan diblokir pada firewall',
                  TERMINATE_DB_SESSION: 'koneksi database akan diputus',
                  RESTART_CONTAINER: 'container akan dihentikan dan dinyalakan ulang',
                  APPLY_NGINX_HARDENING: 'konfigurasi Nginx akan diubah dan dimuat ulang',
                };
                const detail = descriptions[p.action_type] || 'perubahan akan diterapkan pada server';
                const ok = await ctx.confirmAction(`Ubah ke mode perubahan langsung?\n\nAturan ini akan berjalan otomatis tanpa konfirmasi saat ancaman cocok. Dampak: ${detail}.`);
                if (!ok) return;
              }
              await apiFetch(`/api/playbooks/${p.id}`, { method: 'PATCH', body: { dryRun: !p.dry_run } });
              ctx.showToast('Mode playbook diperbarui', 'ok');
              ctx.navigateTo('playbooks');
            },
          }),
      },
      {
        label: 'Status',
        render: (p) =>
          el('button', {
            type: 'button',
            className: p.enabled ? 'btn-primary btn-sm' : 'btn-secondary btn-sm',
            text: p.enabled ? 'Aktif (ON)' : 'Nonaktif (OFF)',
            onClick: async () => {
              if (!p.enabled && !p.dry_run) {
                const ok = await ctx.confirmAction(`Aktifkan aturan perubahan langsung "${p.name}"? Aksi akan berjalan otomatis tanpa konfirmasi berikutnya.`);
                if (!ok) return;
              }
              await apiFetch(`/api/playbooks/${p.id}`, { method: 'PATCH', body: { enabled: !p.enabled } });
              ctx.showToast(`Playbook ${p.name} ${!p.enabled ? 'diaktifkan' : 'dimatikan'}`, 'ok');
              ctx.navigateTo('playbooks');
            },
          }),
      },
    ],
    rows: playbooks,
  });

  const allowForm = el(
    'form',
    {
      className: 'card',
      onSubmit: async (e) => {
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const ips = String(fd.get('allowlist') || '')
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        try {
          await apiFetch('/api/settings/allowlist', { method: 'PUT', body: { allowlist: ips } });
          ctx.showToast('Allowlist IP aman berhasil disimpan!', 'ok');
          ctx.navigateTo('playbooks');
        } catch (err) {
          ctx.showToast(err.message, 'danger');
        }
      },
    },
    el('h2', { text: 'Allowlist IP Terpercaya (Anti Salah Blokir)' }),
    el('div', { className: 'field' }, el('label', { for: 'allow-ips', text: 'Daftar IP / CIDR (pisahkan dengan koma atau baris baru)' }), el('textarea', { id: 'allow-ips', name: 'allowlist', rows: 2, text: allowlist.join(', ') })),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn-primary', text: 'Simpan Allowlist' }))
  );

  const runsTable = createResponsiveTable({
    caption: 'Log eksekusi remediasi manual dan otomatis',
    columns: [
      { label: 'Aksi', render: (r) => r.action_type === 'RECOVER_WEBSITE' ? 'Pulihkan website & cek ulang' : r.action_type },
      { label: 'Target', key: 'target' },
      { label: 'Mode', render: (r) => `${r.mode}${r.dry_run ? ' (dry-run)' : ''}` },
      { label: 'Status', render: (r) => statusBadge(r.status) },
      { label: 'Output', render: (r) => el('span', { className: 'mono', text: (r.output_text || '').slice(0, 140) }) },
      { label: 'Waktu', render: (r) => formatTime(r.executed_at) },
    ],
    rows: runs,
  });

  clearAndAppend(
    root,
    masterCard,
    el('section', { className: 'card' }, el('h2', { text: 'Aturan Playbook Otomatis' }), pbTable),
    allowForm,
    el('section', { className: 'card' }, el('h2', { text: 'Riwayat Eksekusi Remediasi' }), runsTable)
  );
}
