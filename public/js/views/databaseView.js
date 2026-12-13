import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, statusBadge, formatBytes, formatTime } from '../dom.js';

export async function renderDatabaseView(root, ctx) {
  const [{ targets }, { backups, storageLocation }] = await Promise.all([
    apiFetch('/api/databases'),
    apiFetch('/api/backups'),
  ]);

  async function backupStepUp() {
    const confirmPassword = window.prompt('Masukkan password akun admin untuk mengonfirmasi aksi backup.');
    if (confirmPassword === null) return null;
    const payload = { confirmPassword };
    if (ctx.appState.user?.totpEnabled) {
      const confirmTotp = window.prompt('Masukkan kode 2FA 6 digit.');
      if (confirmTotp === null) return null;
      payload.confirmTotp = confirmTotp;
    }
    return payload;
  }

  const inspectRoot = el('div', { className: 'view-root' });

  const addDbForm = el(
    'form',
    {
      className: 'card',
      onSubmit: async (e) => {
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        try {
          await apiFetch('/api/databases', {
            method: 'POST',
            body: {
              name: fd.get('name'),
              engine: fd.get('engine'),
              host: fd.get('host'),
              port: Number(fd.get('port')),
              dbName: fd.get('dbName'),
              username: fd.get('username'),
              password: fd.get('password'),
              containerName: fd.get('containerName'),
              viaDockerExec: fd.get('viaDockerExec') === 'on',
            },
          });
          ctx.showToast('Target database berhasil ditambahkan (kredensial terenkripsi AES-256-GCM)!', 'ok');
          ctx.navigateTo('database');
        } catch (err) {
          ctx.showToast(err.message, 'danger');
        }
      },
    },
    el('h2', { text: 'Daftarkan Target Database (PostgreSQL / Redis)' }),
    el('p', { className: 'muted', text: 'Container PostgreSQL yang bisa dijangkau akan ditambahkan otomatis saat scan. Gunakan tombol ini untuk mencari sekarang, atau isi formulir untuk database lain.' }),
    el('div', { className: 'btn-row' }, el('button', { type: 'button', className: 'btn-secondary', text: 'Temukan Database Docker Sekarang', onClick: async () => {
      try {
        const result = await apiFetch('/api/databases/discover', { method: 'POST' });
        ctx.showToast(result.added ? `${result.added} target PostgreSQL ditemukan.` : (result.reason || 'Tidak ada target PostgreSQL baru.'), result.added ? 'ok' : 'info');
        ctx.navigateTo('database');
      } catch (err) { ctx.showToast(err.message, 'danger'); }
    } })),
    el(
      'div',
      { className: 'form-grid' },
      el('div', { className: 'field' }, el('label', { for: 'db-label', text: 'Label Target' }), el('input', { id: 'db-label', name: 'name', type: 'text', required: true })),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'db-engine', text: 'Engine' }),
        el('select', { id: 'db-engine', name: 'engine' }, el('option', { value: 'postgres', text: 'PostgreSQL' }), el('option', { value: 'redis', text: 'Redis' }))
      ),
      el('div', { className: 'field' }, el('label', { for: 'db-host', text: 'Host / Container Hostname' }), el('input', { id: 'db-host', name: 'host', type: 'text', value: 'postgres', required: true })),
      el('div', { className: 'field' }, el('label', { for: 'db-port', text: 'Port' }), el('input', { id: 'db-port', name: 'port', type: 'number', value: '5432', required: true })),
      el('div', { className: 'field' }, el('label', { for: 'db-name', text: 'Database Awal' }), el('input', { id: 'db-name', name: 'dbName', type: 'text', value: 'postgres' })),
      el('div', { className: 'field' }, el('label', { for: 'db-user', text: 'Username' }), el('input', { id: 'db-user', name: 'username', type: 'text', value: 'raselstr' })),
      el('div', { className: 'field' }, el('label', { for: 'db-pass', text: 'Password (disimpan terenkripsi)' }), el('input', { id: 'db-pass', name: 'password', type: 'password', autocomplete: 'new-password' })),
      el('div', { className: 'field' }, el('label', { for: 'db-cont', text: 'Nama Container (untuk docker exec backup)' }), el('input', { id: 'db-cont', name: 'containerName', type: 'text', value: 'postgres' }))
    ),
    el(
      'label',
      { className: 'checkbox-row' },
      el('input', { type: 'checkbox', name: 'viaDockerExec' }),
      el('span', { text: 'Gunakan docker exec untuk pg_dump backup jika pg_dump lokal tidak terpasang' })
    ),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn-primary', text: 'Simpan & Audit Database' }))
  );

  async function inspectTarget(target) {
    clearAndAppend(inspectRoot, el('div', { className: 'card', text: `Menginspeksi ${target.name} (${target.engine})...` }));
    try {
      const info = await apiFetch(`/api/databases/${target.id}/inspect`);
      if (!info.connected) {
        clearAndAppend(
          inspectRoot,
          el(
            'div',
            { className: 'alert-banner critical' },
            el('strong', { text: `Gagal terhubung ke ${target.name} (${target.host}:${target.port})` }),
            el('p', { text: info.error })
          )
        );
        return;
      }

      if (target.engine === 'redis') {
        clearAndAppend(
          inspectRoot,
          el(
            'section',
            { className: 'card' },
            el('h2', { text: `Inspeksi Redis: ${target.name}` }),
            info.unauthenticatedAccess
              ? el('div', { className: 'alert-banner critical', text: 'PERINGATAN KRITIS: Redis merespons tanpa autentikasi password!' })
              : el('div', { className: 'alert-banner ok', text: 'Redis terlindungi autentikasi password.' }),
            el('p', { text: `Versi: ${info.version} • Memori: ${info.usedMemoryHuman} • Client Aktif: ${info.connectedClients} • Total Keys: ${info.dbSize}` }),
            el('pre', {}, el('code', { text: (info.clients || []).join('\n') || 'Tidak ada client aktif' }))
          )
        );
        return;
      }

      // PostgreSQL Control Center
      const dbTable = createResponsiveTable({
        caption: 'Daftar database PostgreSQL',
        columns: [
          { label: 'Database', key: 'datname' },
          { label: 'Owner', key: 'owner' },
          { label: 'Ukuran', render: (d) => formatBytes(d.size_bytes) },
          { label: 'Koneksi', key: 'connections' },
          { label: 'Tup Returned', render: (d) => Number(d.tup_returned || 0).toLocaleString('id-ID') },
          {
            label: 'Kontrol',
            render: (d) =>
              el(
                'div',
                { className: 'btn-row' },
                el('button', {
                  type: 'button',
                  className: 'btn-secondary btn-sm',
                  text: 'Lihat Tabel',
                  onClick: async () => {
                    const tRes = await apiFetch(`/api/databases/${target.id}/tables/${encodeURIComponent(d.datname)}`);
                    const summary = (tRes.tables || [])
                      .map((t) => `${t.schemaname}.${t.table_name} | rows=${t.live_rows} | seq_scan=${t.seq_scans} | size=${formatBytes(t.total_bytes)}`)
                      .join('\n');
                    ctx.openLogsDialog(`Daftar Tabel: ${d.datname}`, summary || 'Belum ada tabel user.');
                  },
                }),
                el('button', {
                  type: 'button',
                  className: 'btn-primary btn-sm',
                  text: 'Backup Sekarang',
                  onClick: async () => {
                    const bRes = await apiFetch(`/api/databases/${target.id}/backup`, { method: 'POST', body: { dbName: d.datname } });
                    ctx.showToast(`Backup ${d.datname} berhasil & SHA-256 terverifikasi`, 'ok');
                    ctx.navigateTo('database');
                    return bRes;
                  },
                })
              ),
          },
        ],
        rows: info.databases || [],
      });

      const activityTable = createResponsiveTable({
        caption: 'Aktivitas query PostgreSQL real-time untuk deteksi eksfiltrasi',
        columns: [
          { label: 'PID', key: 'pid' },
          { label: 'User / DB', render: (a) => `${a.usename} @ ${a.datname}` },
          { label: 'IP Klien', render: (a) => el('span', { className: 'mono', text: a.client_addr || 'local' }) },
          { label: 'Aplikasi', key: 'application_name' },
          { label: 'Durasi', render: (a) => `${a.duration_sec ?? 0}s (${a.state})` },
          { label: 'Query', render: (a) => el('span', { className: 'mono', text: a.query || '-' }) },
          {
            label: 'Kontrol',
            render: (a) =>
              el('button', {
                type: 'button',
                className: 'btn-danger btn-sm',
                text: 'Putus Sesi',
                onClick: async () => {
                  const ok = await ctx.confirmAction(`Putus paksa koneksi database PID ${a.pid} (${a.usename})?`);
                  if (!ok) return;
                  await apiFetch(`/api/databases/${target.id}/terminate-pid`, { method: 'POST', body: { pid: a.pid } });
                  ctx.showToast(`PID ${a.pid} diputus`, 'ok');
                  inspectTarget(target);
                },
              }),
          },
        ],
        rows: info.activities || [],
      });

      const rolesTable = createResponsiveTable({
        caption: 'Daftar role dan hak istimewa PostgreSQL',
        columns: [
          { label: 'Role', key: 'rolname' },
          { label: 'Superuser', render: (r) => (r.rolsuper ? el('span', { className: 'badge danger', text: 'SUPERUSER' }) : 'Tidak') },
          { label: 'Boleh Login', render: (r) => (r.rolcanlogin ? 'Ya' : 'Dikunci') },
          {
            label: 'Kontrol',
            render: (r) =>
              r.rolname === target.username
                ? el('span', { className: 'muted', text: 'Akun aktif AegisWeb' })
                : el('button', {
                    type: 'button',
                    className: r.rolcanlogin ? 'btn-danger-outline btn-sm' : 'btn-secondary btn-sm',
                    text: r.rolcanlogin ? 'Kunci Login (NOLOGIN)' : 'Aktifkan Login',
                    onClick: async () => {
                      const ok = await ctx.confirmAction(`${r.rolcanlogin ? 'Kunci' : 'Buka'} izin login role "${r.rolname}"?`);
                      if (!ok) return;
                      await apiFetch(`/api/databases/${target.id}/role-login`, {
                        method: 'POST',
                        body: { roleName: r.rolname, allowLogin: !r.rolcanlogin },
                      });
                      ctx.showToast(`Role ${r.rolname} diperbarui`, 'ok');
                      inspectTarget(target);
                    },
                  }),
          },
        ],
        rows: info.roles || [],
      });

      const sqlOut = el('pre', { hidden: true });
      const sqlForm = el(
        'form',
        {
          className: 'card',
          onSubmit: async (e) => {
            e.preventDefault();
            const fd = new FormData(e.currentTarget);
            try {
              const res = await apiFetch(`/api/databases/${target.id}/query`, {
                method: 'POST',
                body: { dbName: fd.get('dbName'), sql: fd.get('sql') },
              });
              sqlOut.hidden = false;
              sqlOut.textContent = JSON.stringify(res, null, 2);
            } catch (err) {
              ctx.showToast(err.message, 'danger');
            }
          },
        },
        el('h3', { text: 'Read-Only SQL Inspector (SELECT / EXPLAIN / SHOW saja)' }),
        el(
          'div',
          { className: 'form-grid' },
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'sql-db', text: 'Database' }),
            el(
              'select',
              { id: 'sql-db', name: 'dbName' },
              (info.databases || []).map((d) => el('option', { value: d.datname, text: d.datname }))
            )
          ),
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'sql-input', text: 'Query Read-Only' }),
            el('textarea', { id: 'sql-input', name: 'sql', rows: 2, required: true, text: 'SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema = \'public\' LIMIT 25;' })
          )
        ),
        el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn-primary', text: 'Jalankan Query Aman' })),
        sqlOut
      );

      clearAndAppend(
        inspectRoot,
        el('section', { className: 'card' }, el('h2', { text: `Inspeksi PostgreSQL: ${target.name} (Skor Keamanan: ${info.securityScore}/100)` }), el('p', { className: 'muted', text: info.version }), dbTable),
        el('section', { className: 'card' }, el('h2', { text: 'Aktivitas Sesi & Deteksi Eksfiltrasi (pg_stat_activity)' }), activityTable),
        el('section', { className: 'card' }, el('h2', { text: 'Audit Role & Hak Istimewa' }), rolesTable),
        sqlForm
      );
    } catch (err) {
      clearAndAppend(inspectRoot, el('div', { className: 'alert-banner critical', text: err.message }));
    }
  }

  const targetsTable = createResponsiveTable({
    caption: 'Daftar server database terdaftar',
    columns: [
      { label: 'Nama', key: 'name' },
      { label: 'Engine', render: (t) => el('span', { className: 'badge info', text: t.engine.toUpperCase() }) },
      { label: 'Endpoint', render: (t) => el('span', { className: 'mono', text: `${t.host}:${t.port}` }) },
      { label: 'Status', render: (t) => statusBadge(t.status) },
      { label: 'Skor', render: (t) => `${t.security_score ?? 0}/100` },
      {
        label: 'Kontrol',
        render: (t) =>
          el(
            'div',
            { className: 'btn-row' },
            el('button', { type: 'button', className: 'btn-primary btn-sm', text: 'Inspeksi & Kontrol', onClick: () => inspectTarget(t) }),
            el('button', {
              type: 'button',
              className: 'btn-danger-outline btn-sm',
              text: 'Hapus',
              onClick: async () => {
                const ok = await ctx.confirmAction(`Hapus target database "${t.name}"?`);
                if (!ok) return;
                await apiFetch(`/api/databases/${t.id}`, { method: 'DELETE' });
                ctx.navigateTo('database');
              },
            })
          ),
      },
    ],
    rows: targets,
  });

  const backupsTable = createResponsiveTable({
    caption: 'Backup yang terdeteksi di penyimpanan server',
    columns: [
      { label: 'Database', key: 'db_name' },
      { label: 'File', render: (b) => el('span', { className: 'mono', text: b.file_path }) },
      { label: 'Ukuran', render: (b) => formatBytes(b.size_bytes) },
      { label: 'SHA-256', render: (b) => el('span', { className: 'mono', text: b.sha256_hash ? `${b.sha256_hash.slice(0, 16)}...` : 'Belum diverifikasi' }) },
      { label: 'Status', render: (b) => statusBadge(b.status) },
      { label: 'Dibuat', render: (b) => formatTime(b.created_at) },
      {
        label: 'Aksi',
        render: (b) => {
          const postgresTargets = targets.filter((target) => target.engine === 'postgres');
          const targetSelect = el('select', { 'aria-label': 'Database tujuan restore' }, postgresTargets.map((target) => el('option', { value: target.id, text: `${target.name} (${target.host}:${target.port})` })));
          if (b.db_target_id) targetSelect.value = String(b.db_target_id);
          const dbNameInput = el('input', { type: 'text', value: /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(b.db_name) ? b.db_name : '', placeholder: 'Nama database tujuan', 'aria-label': 'Nama database tujuan' });
          return el('div', { className: 'btn-row' },
            el('button', {
              type: 'button', className: 'btn-secondary btn-sm', text: 'Verifikasi',
              onClick: async () => {
                const res = await apiFetch(`/api/backups/${b.id}/verify`, { method: 'POST' });
                ctx.showToast(res.valid ? 'File dapat dibaca dan checksum cocok.' : `Verifikasi gagal: ${res.reason || 'format/hash tidak valid'}`, res.valid ? 'ok' : 'danger');
                ctx.navigateTo('database');
              },
            }),
            el('button', {
              type: 'button', className: 'btn-secondary btn-sm', text: 'Salin ke folder',
              onClick: async () => {
                const filename = b.file_path.split('/').pop();
                const suggested = filename.replace(/(\.backup\.gz|\.sql\.gz|\.dump|\.backup|\.sql)$/i, `-copy-${Date.now()}$1`);
                const destinationName = window.prompt('Nama/path relatif di dalam lokasi backup (contoh: salinan/nama.backup.gz). Folder dibuat bila belum ada.', suggested);
                if (!destinationName) return;
                const step = await backupStepUp(); if (!step) return;
                const result = await apiFetch(`/api/backups/${b.id}/storage`, { method: 'POST', body: { ...step, destinationName } });
                ctx.showToast(`Salinan disimpan: ${result.filePath}`, 'ok'); ctx.navigateTo('database');
              },
            }),
            el('button', {
              type: 'button', className: 'btn-danger-outline btn-sm', text: 'Pindahkan',
              onClick: async () => {
                const filename = b.file_path.split('/').pop();
                const destinationName = window.prompt('Folder/nama tujuan relatif di dalam lokasi backup. File sumber akan dipindahkan.', filename);
                if (!destinationName) return;
                const confirmed = await ctx.confirmAction(`Pindahkan file ${filename}? Aplikasi tidak akan menyimpan file sumber di lokasi lamanya.`);
                if (!confirmed) return;
                const step = await backupStepUp(); if (!step) return;
                const result = await apiFetch(`/api/backups/${b.id}/storage`, { method: 'POST', body: { ...step, destinationName, move: true } });
                ctx.showToast(`File dipindahkan: ${result.filePath}`, 'ok'); ctx.navigateTo('database');
              },
            }),
            el('div', { className: 'form-grid' }, targetSelect, dbNameInput,
              el('button', {
                type: 'button', className: 'btn-danger btn-sm', text: 'Restore database',
                disabled: postgresTargets.length === 0,
                onClick: async () => {
                  const dbName = dbNameInput.value.trim();
                  if (!targetSelect.value || !dbName) { ctx.showToast('Pilih target PostgreSQL dan isi nama database tujuan.', 'warn'); return; }
                  const confirmed = await ctx.confirmAction(`RESTORE akan menimpa objek database ${dbName}. Aplikasi membuat backup keselamatan database tujuan lebih dulu. Lanjutkan hanya setelah memeriksa file dan target.`);
                  if (!confirmed) return;
                  const step = await backupStepUp(); if (!step) return;
                  const result = await apiFetch(`/api/backups/${b.id}/restore`, { method: 'POST', body: { ...step, targetId: targetSelect.value, dbName } });
                  ctx.showToast(`Restore selesai. Backup keselamatan ID ${result.safetyBackupId}.`, 'ok'); ctx.navigateTo('database');
                },
              })
            )
          );
        },
      },
    ],
    rows: backups,
  });

  clearAndAppend(
    root,
    addDbForm,
    el('section', { className: 'card' }, el('h2', { text: 'Target Database Terdaftar' }), targets.length ? targetsTable : el('p', { className: 'muted', text: 'Belum ada target. Pilih “Temukan Database Docker Sekarang” atau daftarkan host dan kredensial database secara manual.' })),
    inspectRoot,
    el('section', { className: 'card' }, el('h2', { text: `Backup Database di Server (${backups.length})` }), el('p', { className: 'muted', text: `Lokasi yang dipindai: ${storageLocation}. AegisWeb mendeteksi file backup PostgreSQL dan dapat membuat backup dari target. Restore menimpa objek database tujuan; backup keselamatan dibuat lebih dulu. Salin/pindah ke disk lain harus memakai mount yang tersedia di bawah lokasi ini.` }), backups.length ? backupsTable : el('p', { className: 'muted', text: 'Belum ada file backup yang terdeteksi. Atur BACKUP_ROOT atau jalankan “Backup Sekarang” pada database PostgreSQL.' }))
  );
}
