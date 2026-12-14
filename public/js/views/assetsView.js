import { apiFetch } from '../api.js';
import { el, clearAndAppend, createResponsiveTable, statusBadge, formatBytes, formatTime } from '../dom.js';

function filterLabel(filter) {
  const map = {
    all: 'Semua Aset (File, PDF & Foto)',
    documents: 'Khusus PDF & Dokumen',
    photos: 'Khusus Foto & Gambar',
  };
  return map[filter] || filter || '-';
}

function parseSourcesJson(raw) {
  try {
    const parsed = JSON.parse(raw || '[]');
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export async function renderAssetsView(root, ctx) {
  const canCreate = ['admin', 'operator'].includes(ctx.appState.user?.role);
  const isAdmin = ctx.appState.user?.role === 'admin';

  const [{ sources, storageLocation, disk, schedule }, backupsData] = await Promise.all([
    apiFetch('/api/asset-sources'),
    apiFetch('/api/asset-backups'),
  ]);
  const backups = backupsData.backups || [];
  const activeJobs = backupsData.activeJobs || [];

  const totalAssetsBytes = sources.reduce((sum, s) => sum + Number(s.stats?.totalBytes || 0), 0);
  const totalPdfCount = sources.reduce((sum, s) => sum + Number(s.stats?.pdfCount || 0), 0);
  const totalPhotoCount = sources.reduce((sum, s) => sum + Number(s.stats?.photoCount || 0), 0);
  const totalFilesCount = sources.reduce((sum, s) => sum + Number(s.stats?.totalFiles || 0), 0);
  const totalZipBytes = backups.reduce((sum, b) => sum + Number(b.size_bytes || 0), 0);

  const kpiGrid = el(
    'section',
    { className: 'kpi-grid' },
    el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Sumber Aset Website' }), el('strong', { className: 'kpi-value', text: String(sources.length) }), el('span', { className: 'hint', text: `${sources.filter((s) => s.containerStatus === 'running').length} container aktif terdeteksi` })),
    el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Total Aset Terpantau' }), el('strong', { className: 'kpi-value', text: totalFilesCount.toLocaleString('id-ID') }), el('span', { className: 'hint', text: `${totalPdfCount.toLocaleString('id-ID')} PDF • ${totalPhotoCount.toLocaleString('id-ID')} foto (${formatBytes(totalAssetsBytes)})` })),
    el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Arsip ZIP Tersimpan' }), el('strong', { className: 'kpi-value', text: String(backups.length) }), el('span', { className: 'hint', text: `Total ukuran arsip: ${formatBytes(totalZipBytes)}` })),
    el('article', { className: 'card' }, el('span', { className: 'muted', text: 'Ruang Kosong Disk Backup' }), el('strong', { className: 'kpi-value', text: formatBytes(disk?.freeBytes || 0) }), el('span', { className: 'hint mono', text: storageLocation || '/srv/backups/assets' }))
  );

  // Progress box for active ZIP job
  const progressBar = el('progress', { id: 'asset-backup-progress', className: 'asset-progress', max: '100' });
  const progressLabel = el('label', { for: 'asset-backup-progress', text: 'Menyiapkan arsip ZIP aset website...' });
  const progressDetail = el('span', { className: 'hint', text: '' });
  const progressStatusBanner = el('div', { role: 'status', 'aria-live': 'polite', className: 'visually-hidden', text: '' });
  const progressCard = el('section', { className: 'card progress-card', hidden: true }, progressLabel, progressBar, progressDetail);

  let pollTimer = null;
  function stopJobPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }
  ctx.appState.viewCleanup = stopJobPolling;

  function updateProgressUi(job) {
    progressCard.hidden = false;
    progressLabel.textContent = job.status === 'running'
      ? `Membuat ZIP (${job.currentSource || 'memproses'}): ${job.processedFiles}/${job.totalEstimatedFiles || '?'} file`
      : job.status === 'completed'
        ? `Backup ZIP selesai (${job.results?.length || 1} arsip)`
        : `Backup ZIP gagal: ${job.error || 'Terjadi kesalahan'}`;

    if (job.totalEstimatedFiles > 0 && job.processedFiles > 0) {
      progressBar.setAttribute('value', String(Math.min(100, job.percent || 0)));
    } else if (job.status === 'completed') {
      progressBar.setAttribute('value', '100');
    } else {
      progressBar.removeAttribute('value');
    }

    progressDetail.textContent = job.status === 'running'
      ? `Terproses ${formatBytes(job.processedBytes)} dari perkiraan ${formatBytes(job.totalEstimatedBytes)} • Filter: ${filterLabel(job.assetFilter)}`
      : job.status === 'completed'
        ? (job.results || []).map((r) => `${r.archiveName} (${formatBytes(r.sizeBytes)}, ${r.fileCount} file)`).join(' • ')
        : job.error;
  }

  function startJobPolling(jobId) {
    stopJobPolling();
    pollTimer = setInterval(async () => {
      try {
        const res = await apiFetch(`/api/asset-backups/jobs/${encodeURIComponent(jobId)}`);
        const job = res.job;
        updateProgressUi(job);
        if (job.status === 'completed') {
          stopJobPolling();
          progressStatusBanner.textContent = `Backup ZIP selesai: ${(job.results || []).map((r) => r.archiveName).join(', ')}`;
          ctx.showToast('Backup ZIP aset website selesai dan terverifikasi!', 'ok');
          ctx.navigateTo('assets');
        } else if (job.status === 'failed') {
          stopJobPolling();
          progressStatusBanner.textContent = `Backup ZIP gagal: ${job.error}`;
          ctx.showToast(`Backup ZIP gagal: ${job.error}`, 'danger');
        }
      } catch {
        stopJobPolling();
      }
    }, 1200);
  }

  const runningJob = activeJobs.find((j) => j.status === 'running');
  if (runningJob) {
    updateProgressUi(runningJob);
    startJobPolling(runningJob.id);
  }

  // Destination modal dialog for safe Copy / Move without window.prompt
  const destDialogTitle = el('h1', { id: 'asset-dest-title', text: 'Salin / Pindah Arsip ZIP' });
  const destDialogDesc = el('p', { className: 'muted', text: '' });
  const destInput = el('input', {
    id: 'asset-dest-input',
    name: 'destinationName',
    type: 'text',
    required: true,
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    'aria-describedby': 'asset-dest-hint',
  });
  const destMoveCb = el('input', { id: 'asset-dest-move', name: 'move', type: 'checkbox' });
  const destHint = el('span', { id: 'asset-dest-hint', className: 'hint', text: 'Path relatif di dalam BACKUP_ROOT (contoh: mirror/assets-hari-ini.zip). Tanpa "..".' });
  const destForm = el(
    'form',
    { method: 'dialog' },
    el('div', { className: 'field' }, el('label', { for: 'asset-dest-input', text: 'Nama / Subfolder Tujuan' }), destInput, destHint),
    el('div', { className: 'radio-choice' }, destMoveCb, el('label', { for: 'asset-dest-move', text: 'Pindahkan file (hapus arsip di lokasi asal setelah disalin)' })),
    el(
      'div',
      { className: 'dialog-actions' },
      el('button', { type: 'button', className: 'btn-secondary', text: 'Batal', onClick: () => destDialog.close('cancel') }),
      el('button', { type: 'submit', className: 'btn-primary', text: 'Lanjutkan' })
    )
  );
  const destDialog = el('dialog', { 'aria-labelledby': 'asset-dest-title' }, destDialogTitle, destDialogDesc, destForm);
  destDialog.addEventListener('close', () => {
    destDialog.returnValue = '';
  });

  function promptDestinationDialog({ title, description, defaultValue }) {
    return new Promise((resolve) => {
      destDialogTitle.textContent = title;
      destDialogDesc.textContent = description;
      destInput.value = defaultValue;
      destMoveCb.checked = false;
      const onSubmit = (e) => {
        e.preventDefault();
        const val = destInput.value.trim();
        if (!val) return;
        const move = Boolean(destMoveCb.checked);
        cleanup();
        destDialog.close('ok');
        resolve({ destinationName: val, move });
      };
      const onClose = () => {
        cleanup();
        resolve(null);
      };
      const cleanup = () => {
        destForm.removeEventListener('submit', onSubmit);
        destDialog.removeEventListener('close', onClose);
      };
      destForm.addEventListener('submit', onSubmit);
      destDialog.addEventListener('close', onClose);
      destDialog.showModal();
    });
  }

  // Backup builder form
  const sourceCheckboxes = [];
  const selectionSummary = el('p', { className: 'hint', text: '' });
  const submitBackupBtn = el('button', { type: 'submit', className: 'btn-primary', text: 'Buat Backup ZIP Sekarang', disabled: !canCreate || sources.length === 0 });

  function getSelectedFilter() {
    const checked = backupForm?.querySelector('input[name="assetFilter"]:checked');
    return checked ? checked.value : 'all';
  }

  function updateSelectionSummary() {
    const filter = getSelectedFilter();
    const chosenIds = new Set(sourceCheckboxes.filter((cb) => cb.checked).map((cb) => cb.value));
    const chosen = sources.filter((s) => chosenIds.has(s.id));
    if (chosen.length === 0) {
      selectionSummary.textContent = 'Belum ada sumber aset website yang dipilih.';
      return;
    }
    const estFiles = chosen.reduce((sum, s) => {
      if (filter === 'documents') return sum + Number(s.stats?.documentCount || 0);
      if (filter === 'photos') return sum + Number(s.stats?.photoCount || 0);
      return sum + Number(s.stats?.totalFiles || 0);
    }, 0);
    const estBytes = chosen.reduce((sum, s) => {
      const totalB = Number(s.stats?.totalBytes || 0);
      const totalF = Number(s.stats?.totalFiles || 0);
      if (filter === 'all' || totalF <= 0) return sum + totalB;
      const matchF = filter === 'documents' ? Number(s.stats?.documentCount || 0) : Number(s.stats?.photoCount || 0);
      return sum + Math.round((totalB * matchF) / totalF);
    }, 0);
    selectionSummary.textContent = `Terpilih: ${chosen.length} website • Perkiraan ${estFiles.toLocaleString('id-ID')} file (~${formatBytes(estBytes)}). File rahasia (.env, .key, cache browser) otomatis dikecualikan.`;
  }

  const sourceChoiceCards = sources.map((src) => {
    const cbId = `src-cb-${src.id}`;
    const cb = el('input', {
      type: 'checkbox',
      id: cbId,
      name: 'sourceIds',
      value: src.id,
      checked: !src.largeDataset,
      onChange: updateSelectionSummary,
    });
    sourceCheckboxes.push(cb);
    return el(
      'div',
      { className: 'asset-choice-card' },
      cb,
      el(
        'label',
        { for: cbId, className: 'asset-choice-label' },
        el(
          'span',
          { className: 'asset-choice-title' },
          src.label,
          src.largeDataset ? el('span', { className: 'badge warn', text: 'Dataset Besar' }) : null
        ),
        el('span', { className: 'hint mono', text: src.domain || src.sourcePathDisplay }),
        el('span', {
          className: 'hint',
          text: `${Number(src.stats?.totalFiles || 0).toLocaleString('id-ID')} file (${src.stats?.pdfCount || 0} PDF, ${src.stats?.photoCount || 0} foto) • ${formatBytes(src.stats?.totalBytes || 0)}`,
        })
      )
    );
  });

  const filterRadios = [
    ['all', 'Semua Aset (File, PDF & Foto)', true],
    ['documents', 'Khusus PDF & Dokumen (.pdf, .docx, .xlsx, .zip)', false],
    ['photos', 'Khusus Foto & Gambar (.jpg, .png, .webp, .svg)', false],
  ].map(([val, label, checked]) => {
    const id = `asset-filter-${val}`;
    return el(
      'div',
      { className: 'radio-choice' },
      el('input', { type: 'radio', id, name: 'assetFilter', value: val, checked, onChange: updateSelectionSummary }),
      el('label', { for: id, text: label })
    );
  });

  const bundleRadios = [
    ['combined', '1 File ZIP Gabungan (folder per website + MANIFEST.json)', true],
    ['separate', '1 File ZIP Terpisah per Website', false],
  ].map(([val, label, checked]) => {
    const id = `asset-bundle-${val}`;
    return el(
      'div',
      { className: 'radio-choice' },
      el('input', { type: 'radio', id, name: 'bundleMode', value: val, checked }),
      el('label', { for: id, text: label })
    );
  });

  const manualOverwriteCb = el('input', {
    id: 'asset-overwrite-latest',
    type: 'checkbox',
    name: 'overwriteLatest',
    checked: true,
  });

  async function launchBackupJob({ sourceIds, assetFilter, bundleMode, overwriteLatest = Boolean(manualOverwriteCb.checked) }) {
    submitBackupBtn.disabled = true;
    try {
      const res = await apiFetch('/api/asset-backups', {
        method: 'POST',
        body: { sourceIds, assetFilter, bundleMode, overwriteLatest },
      });
      updateProgressUi(res.job);
      startJobPolling(res.job.id);
      ctx.showToast('Proses pembuatan arsip ZIP dimulai...', 'info');
    } catch (err) {
      ctx.showToast(err.message, 'danger');
    } finally {
      submitBackupBtn.disabled = !canCreate || sources.length === 0;
    }
  }

  const backupForm = el(
    'form',
    {
      className: 'card',
      'aria-labelledby': 'asset-backup-heading',
      onSubmit: async (e) => {
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const selectedIds = fd.getAll('sourceIds').map((x) => String(x));
        if (selectedIds.length === 0) {
          ctx.showToast('Pilih minimal satu website untuk dibackup.', 'warn');
          sourceCheckboxes[0]?.focus();
          return;
        }
        const assetFilter = String(fd.get('assetFilter') || 'all');
        const bundleMode = String(fd.get('bundleMode') || 'combined');
        const overwriteLatest = fd.get('overwriteLatest') === 'on';
        const hasLarge = sources.some((s) => selectedIds.includes(s.id) && s.largeDataset);
        if (hasLarge) {
          const ok = await ctx.confirmAction('Anda menyertakan dataset besar (> 2 GB, seperti Nextcloud). Proses ZIP dapat memakan waktu dan ruang disk besar. Lanjutkan?');
          if (!ok) return;
        }
        await launchBackupJob({ sourceIds: selectedIds, assetFilter, bundleMode, overwriteLatest });
      },
    },
    el('h2', { id: 'asset-backup-heading', text: 'Buat Backup ZIP Aset Website' }),
    el('p', { className: 'muted', text: 'Satukan file PDF, dokumen, dan foto yang sudah diupload dari seluruh website ke dalam arsip ZIP terverifikasi SHA-256.' }),
    el(
      'fieldset',
      { className: 'option-fieldset' },
      el('legend', { text: '1. Pilih Website & Sumber Aset' }),
      el(
        'div',
        { className: 'btn-row' },
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: 'Pilih Semua Web App (Cepat)',
          onClick: () => {
            const largeSet = new Set(sources.filter((s) => s.largeDataset).map((s) => s.id));
            for (const cb of sourceCheckboxes) cb.checked = !largeSet.has(cb.value);
            updateSelectionSummary();
          },
        }),
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: 'Pilih Semua (Termasuk Dataset Besar)',
          onClick: () => {
            for (const cb of sourceCheckboxes) cb.checked = true;
            updateSelectionSummary();
          },
        }),
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: 'Kosongkan Pilihan',
          onClick: () => {
            for (const cb of sourceCheckboxes) cb.checked = false;
            updateSelectionSummary();
          },
        })
      ),
      sources.length
        ? el('div', { className: 'asset-source-grid' }, sourceChoiceCards)
        : el('p', { className: 'muted', text: 'Tidak ada volume/folder media website yang terdeteksi.' })
    ),
    el(
      'fieldset',
      { className: 'option-fieldset' },
      el('legend', { text: '2. Filter Jenis Aset yang Dibackup' }),
      el('div', { className: 'radio-group' }, filterRadios)
    ),
    el(
      'fieldset',
      { className: 'option-fieldset' },
      el('legend', { text: '3. Format Paket Arsip ZIP' }),
      el('div', { className: 'radio-group' }, bundleRadios)
    ),
    el(
      'div',
      { className: 'radio-choice' },
      manualOverwriteCb,
      el('label', { for: 'asset-overwrite-latest', text: 'Hanya simpan backup terakhir (timpa file ZIP lama setelah arsip baru terverifikasi)' })
    ),
    selectionSummary,
    el('div', { className: 'btn-row' }, submitBackupBtn)
  );
  updateSelectionSummary();

  // Discovered sources table
  const sourcesTable = createResponsiveTable({
    caption: 'Daftar sumber folder dan volume media per website',
    columns: [
      { label: 'Website / Aplikasi', render: (s) => el('div', {}, el('strong', { text: s.label }), s.domain ? el('div', { className: 'muted mono', text: s.domain }) : null) },
      { label: 'Container & Path Sumber', render: (s) => el('div', {}, el('span', { className: 'mono', text: s.sourcePathDisplay }), s.volumeName ? el('div', { className: 'hint mono', text: `Volume: ${s.volumeName}` }) : null) },
      { label: 'PDF / Dokumen', render: (s) => `${(s.stats?.pdfCount || 0).toLocaleString('id-ID')} PDF (${(s.stats?.documentCount || 0).toLocaleString('id-ID')} dok)` },
      { label: 'Foto / Gambar', render: (s) => `${(s.stats?.photoCount || 0).toLocaleString('id-ID')} foto` },
      { label: 'Ukuran & Status', render: (s) => el('div', {}, el('strong', { text: formatBytes(s.stats?.totalBytes || 0) }), ' ', statusBadge(s.containerStatus === 'running' ? 'running' : s.containerStatus === 'local' ? 'ready' : 'pending'), s.stats?.probeError ? el('div', { className: 'hint', text: s.stats.probeError }) : null) },
      {
        label: 'Aksi Cepat',
        render: (s) =>
          el('button', {
            type: 'button',
            className: 'btn-secondary btn-sm',
            text: 'Backup ZIP',
            'aria-label': `Backup ZIP aset ${s.label}`,
            disabled: !canCreate,
            onClick: async () => {
              if (s.largeDataset) {
                const ok = await ctx.confirmAction(`Sumber ${s.label} berukuran ${formatBytes(s.stats?.totalBytes || 0)}. Buat arsip ZIP sekarang?`);
                if (!ok) return;
              }
              await launchBackupJob({ sourceIds: [s.id], assetFilter: getSelectedFilter(), bundleMode: 'combined' });
            },
          }),
      },
    ],
    rows: sources,
  });

  // Stored ZIP backups table
  const backupsTable = createResponsiveTable({
    caption: 'Daftar file backup ZIP aset website di server',
    columns: [
      {
        label: 'Arsip ZIP',
        render: (b) =>
          el(
            'div',
            {},
            el('strong', { className: 'mono', text: b.archive_name }),
            el('div', { className: 'hint', text: filterLabel(b.asset_filter) })
          ),
      },
      {
        label: 'Website Tercakup',
        render: (b) => {
          const srcs = parseSourcesJson(b.sources_json);
          if (!srcs.length) return el('span', { className: 'muted', text: 'Discovered ZIP' });
          return el('div', { className: 'btn-row' }, srcs.map((s) => el('span', { className: 'badge info', text: s.label || s.id })));
        },
      },
      { label: 'Isi & Ukuran', render: (b) => `${Number(b.file_count || 0).toLocaleString('id-ID')} file • ${formatBytes(b.size_bytes)}` },
      { label: 'SHA-256', render: (b) => el('span', { className: 'mono', text: b.sha256_hash ? `${b.sha256_hash.slice(0, 16)}...` : 'Belum dicek' }) },
      { label: 'Status & Waktu', render: (b) => el('div', {}, statusBadge(b.status), el('div', { className: 'hint', text: `${formatTime(b.created_at)} • ${b.created_by}` })) },
      {
        label: 'Aksi',
        render: (b) =>
          el(
            'div',
            { className: 'btn-row' },
            canCreate
              ? el('a', {
                  href: `/api/asset-backups/${b.id}/download`,
                  download: b.archive_name,
                  className: 'btn-primary btn-sm',
                  text: 'Unduh ZIP',
                  'aria-label': `Unduh arsip ZIP ${b.archive_name}`,
                })
              : null,
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: 'Lihat Isi',
              'aria-label': `Lihat isi arsip ZIP ${b.archive_name}`,
              onClick: async () => {
                try {
                  const res = await apiFetch(`/api/asset-backups/${b.id}/contents?limit=500`);
                  const lines = (res.entries || []).map(
                    (entry) => `[${entry.category.toUpperCase()}] ${entry.name} (${formatBytes(entry.uncompressedSize)})`
                  );
                  const header = `Total entri: ${res.entryCount}${res.truncated ? ' (menampilkan 500 pertama)' : ''}\n\n`;
                  ctx.openLogsDialog(`Isi Arsip: ${b.archive_name}`, header + (lines.join('\n') || 'Kosong.'));
                } catch (err) {
                  ctx.showToast(err.message, 'danger');
                }
              },
            }),
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: 'Verifikasi',
              'aria-label': `Verifikasi integritas ZIP ${b.archive_name}`,
              onClick: async () => {
                try {
                  const res = await apiFetch(`/api/asset-backups/${b.id}/verify`, { method: 'POST' });
                  ctx.showToast(
                    res.valid
                      ? `Arsip ZIP valid (${res.entryCount} file, SHA-256 & CRC cocok).`
                      : `Verifikasi gagal: ${res.reason || res.detail || 'ZIP rusak / checksum berubah'}`,
                    res.valid ? 'ok' : 'danger'
                  );
                  ctx.navigateTo('assets');
                } catch (err) {
                  ctx.showToast(err.message, 'danger');
                }
              },
            }),
            isAdmin
              ? el('button', {
                  type: 'button',
                  className: 'btn-secondary btn-sm',
                  text: 'Salin / Pindah',
                  'aria-label': `Salin atau pindahkan arsip ZIP ${b.archive_name}`,
                  onClick: async () => {
                    const suggested = `mirror/${b.archive_name}`;
                    const choice = await promptDestinationDialog({
                      title: 'Salin / Pindahkan Arsip ZIP ke Subfolder / Mount Disk Lain',
                      description: `File sumber: ${b.archive_name}. Masukkan path relatif di dalam BACKUP_ROOT (mis. mount disk /data atau NAS di bawah BACKUP_ROOT).`,
                      defaultValue: suggested,
                    });
                    if (!choice) return;
                    try {
                      const result = await apiFetch(`/api/asset-backups/${b.id}/storage`, {
                        method: 'POST',
                        body: { destinationName: choice.destinationName, move: choice.move },
                      });
                      ctx.showToast(result.moved ? `Arsip dipindahkan ke ${result.filePath}` : `Arsip disalin ke ${result.filePath}`, 'ok');
                      if (result.moved) ctx.navigateTo('assets');
                    } catch (err) {
                      ctx.showToast(err.message, 'danger');
                    }
                  },
                })
              : null,
            isAdmin
              ? el('button', {
                  type: 'button',
                  className: 'btn-danger-outline btn-sm',
                  text: 'Hapus',
                  'aria-label': `Hapus arsip ZIP ${b.archive_name}`,
                  onClick: async () => {
                    const ok = await ctx.confirmAction(`Hapus arsip ZIP "${b.archive_name}" (${formatBytes(b.size_bytes)}) dari disk?`);
                    if (!ok) return;
                    try {
                      await apiFetch(`/api/asset-backups/${b.id}`, { method: 'DELETE', body: {} });
                      ctx.showToast(`Arsip ${b.archive_name} dihapus.`, 'ok');
                      ctx.navigateTo('assets');
                    } catch (err) {
                      ctx.showToast(err.message, 'danger');
                    }
                  },
                })
              : null
          ),
      },
    ],
    rows: backups,
  });

  // Automated Schedule Form
  const configuredSchedIds = Array.isArray(schedule?.sourceIds) ? schedule.sourceIds.filter(Boolean) : [];
  const schedCheckboxes = [];
  const schedSourceCards = sources.map((src) => {
    const cbId = `sched-src-${src.id}`;
    const isChecked = configuredSchedIds.length > 0
      ? configuredSchedIds.includes(src.id)
      : Boolean(schedule?.includeLarge) || !src.largeDataset;
    const cb = el('input', {
      type: 'checkbox',
      id: cbId,
      name: 'schedSourceIds',
      value: src.id,
      checked: isChecked,
    });
    schedCheckboxes.push(cb);
    return el(
      'div',
      { className: 'asset-choice-card' },
      cb,
      el(
        'label',
        { for: cbId, className: 'asset-choice-label' },
        el(
          'span',
          { className: 'asset-choice-title' },
          src.label,
          src.largeDataset ? el('span', { className: 'badge warn', text: 'Dataset Besar' }) : null
        ),
        el('span', { className: 'hint mono', text: src.domain || src.sourcePathDisplay }),
        el('span', { className: 'hint', text: `${Number(src.stats?.totalFiles || 0).toLocaleString('id-ID')} file • ${formatBytes(src.stats?.totalBytes || 0)}` })
      )
    );
  });

  const scheduleForm = el(
    'form',
    {
      className: 'card',
      'aria-labelledby': 'asset-sched-heading',
      onSubmit: async (e) => {
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const enabled = fd.get('enabled') === 'on';
        const selectedSchedIds = fd.getAll('schedSourceIds').map((x) => String(x));
        if (enabled && selectedSchedIds.length === 0) {
          ctx.showToast('Pilih minimal satu website untuk backup ZIP terjadwal.', 'warn');
          schedCheckboxes[0]?.focus();
          return;
        }
        try {
          await apiFetch('/api/asset-backups/schedule', {
            method: 'PUT',
            body: {
              enabled,
              intervalHours: Number(fd.get('intervalHours') || 24),
              assetFilter: String(fd.get('assetFilter') || 'all'),
              bundleMode: String(fd.get('bundleMode') || 'combined'),
              sourceIds: selectedSchedIds,
              overwriteLatest: fd.get('overwriteLatest') === 'on',
              retentionCount: Number(fd.get('retentionCount') || 1),
              includeLarge: fd.get('includeLarge') === 'on',
              mirrorSubdir: String(fd.get('mirrorSubdir') || '').trim(),
            },
          });
          ctx.showToast('Jadwal backup ZIP otomatis disimpan.', 'ok');
          ctx.navigateTo('assets');
        } catch (err) {
          ctx.showToast(err.message, 'danger');
        }
      },
    },
    el('div', { className: 'card-header' }, el('h2', { id: 'asset-sched-heading', text: 'Jadwal Backup ZIP Otomatis & Retensi' }), statusBadge(schedule?.enabled ? 'active' : 'pending')),
    el('p', { className: 'muted', text: `Eksekusi otomatis terakhir: ${schedule?.lastRunAt ? formatTime(schedule.lastRunAt) : 'Belum pernah berjalan'}. Pilih website tertentu saja (misalnya hanya Perjadin, TKDD, dan Portal) atau pilih semua.` }),
    el(
      'fieldset',
      { className: 'option-fieldset' },
      el('legend', { text: 'Website yang Masuk Jadwal Otomatis' }),
      el(
        'div',
        { className: 'btn-row' },
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: 'Semua Web App (< 2 GB)',
          onClick: () => {
            const largeSet = new Set(sources.filter((s) => s.largeDataset).map((s) => s.id));
            for (const cb of schedCheckboxes) cb.checked = !largeSet.has(cb.value);
          },
        }),
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: 'Pilih Semua',
          onClick: () => {
            for (const cb of schedCheckboxes) cb.checked = true;
          },
        }),
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: 'Kosongkan',
          onClick: () => {
            for (const cb of schedCheckboxes) cb.checked = false;
          },
        })
      ),
      sources.length
        ? el('div', { className: 'asset-source-grid' }, schedSourceCards)
        : el('p', { className: 'muted', text: 'Belum ada sumber aset website terdeteksi.' })
    ),
    el(
      'div',
      { className: 'form-grid' },
      el('div', { className: 'field' }, el('label', { for: 'sched-interval', text: 'Interval Backup (Jam)' }), el('input', { id: 'sched-interval', name: 'intervalHours', type: 'number', min: '1', max: '168', value: String(schedule?.intervalHours || 24), required: true })),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'sched-filter', text: 'Jenis Aset' }),
        el(
          'select',
          { id: 'sched-filter', name: 'assetFilter' },
          el('option', { value: 'all', text: 'Semua Aset (File, PDF & Foto)', selected: (schedule?.assetFilter || 'all') === 'all' }),
          el('option', { value: 'documents', text: 'Khusus PDF & Dokumen', selected: schedule?.assetFilter === 'documents' }),
          el('option', { value: 'photos', text: 'Khusus Foto & Gambar', selected: schedule?.assetFilter === 'photos' })
        )
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'sched-bundle', text: 'Format Paket ZIP' }),
        el(
          'select',
          { id: 'sched-bundle', name: 'bundleMode' },
          el('option', { value: 'combined', text: '1 File ZIP Gabungan', selected: (schedule?.bundleMode || 'combined') === 'combined' }),
          el('option', { value: 'separate', text: '1 File ZIP Terpisah per Website', selected: schedule?.bundleMode === 'separate' })
        )
      ),
      el('div', { className: 'field' }, el('label', { for: 'sched-retention', text: 'Simpan Maksimal (jika mode timpa dimatikan)' }), el('input', { id: 'sched-retention', name: 'retentionCount', type: 'number', min: '1', max: '60', value: String(schedule?.overwriteLatest !== false ? 1 : (schedule?.retentionCount || 7)), required: true })),
      el('div', { className: 'field' }, el('label', { for: 'sched-mirror', text: 'Subfolder Mirror Tambahan (opsional)' }), el('input', { id: 'sched-mirror', name: 'mirrorSubdir', type: 'text', value: schedule?.mirrorSubdir || '', autocomplete: 'off', autocorrect: 'off', spellcheck: 'false' }))
    ),
    el(
      'div',
      { className: 'radio-group' },
      el('div', { className: 'radio-choice' }, el('input', { id: 'sched-enabled', type: 'checkbox', name: 'enabled', checked: Boolean(schedule?.enabled) }), el('label', { for: 'sched-enabled', text: 'Aktifkan backup ZIP terjadwal otomatis' })),
      el('div', { className: 'radio-choice' }, el('input', { id: 'sched-overwrite-latest', type: 'checkbox', name: 'overwriteLatest', checked: schedule?.overwriteLatest !== false }), el('label', { for: 'sched-overwrite-latest', text: 'Hanya simpan backup terakhir (timpa file lama)' })),
      el('div', { className: 'radio-choice' }, el('input', { id: 'sched-include-large', type: 'checkbox', name: 'includeLarge', checked: Boolean(schedule?.includeLarge) }), el('label', { for: 'sched-include-large', text: 'Sertakan dataset besar (> 2 GB) saat semua dipilih' }))
    ),
    isAdmin
      ? el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn-primary', text: 'Simpan Jadwal Otomatis' }))
      : el('p', { className: 'hint', text: 'Hanya Admin yang dapat mengubah jadwal backup otomatis.' })
  );

  // Off-server / Realtime Anti-Server-Down Guide
  const drCard = el(
    'section',
    { className: 'card' },
    el('h2', { text: 'Sinkronisasi Real-Time & Pencegahan Server Down (Off-Server)' }),
    el('p', { className: 'muted', text: 'Arsip ZIP aset tersimpan di /data/asset-backups (disk kedua) dan dump database di /home/serverbkad/srv/backups. Untuk mencegah kehilangan data bila server mati total, sinkronkan kedua folder tersebut ke NAS/PC kantor atau cloud:' }),
    el('pre', {}, el('code', {
      text: [
        '# 1. Sinkronisasi Real-Time (event-driven) via inotifywait + rsync ke server cadangan/NAS:',
        'inotifywait -m -r -e close_write,moved_to,delete /data/asset-backups/ /home/serverbkad/srv/backups/ | while read -r dir ev file; do',
        '  rsync -azR /data/asset-backups/ /home/serverbkad/srv/backups/ backupuser@192.168.66.XX:/mnt/backup-bkad/',
        'done',
        '',
        '# 2. Sinkronisasi terenkripsi ke Cloud Object Storage (R2 / S3 / Google Drive) tiap 5 menit via rclone:',
        '*/5 * * * * rclone sync /data/asset-backups/ remote-bkad:bkad-assets/ --fast-list && rclone sync /home/serverbkad/srv/backups/ remote-bkad:bkad-db/ --fast-list',
      ].join('\n'),
    }))
  );

  clearAndAppend(
    root,
    progressStatusBanner,
    destDialog,
    kpiGrid,
    progressCard,
    backupForm,
    el(
      'section',
      { className: 'card' },
      el(
        'div',
        { className: 'card-header' },
        el('h2', { text: `Sumber Aset Terdeteksi (${sources.length})` }),
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: 'Segarkan Scan Aset',
          onClick: async () => {
            await apiFetch('/api/asset-sources?refresh=1');
            ctx.navigateTo('assets');
          },
        })
      ),
      sources.length ? sourcesTable : el('p', { className: 'muted', text: 'Belum ada direktori/volume media website yang terdeteksi.' })
    ),
    el(
      'section',
      { className: 'card' },
      el('h2', { text: `Arsip Backup ZIP Tersimpan (${backups.length})` }),
      el('p', { className: 'muted', text: `Lokasi penyimpanan: ${storageLocation}. Semua arsip diperiksa integritasnya dengan SHA-256 dan uji struktur/CRC ZIP.` }),
      backups.length ? backupsTable : el('p', { className: 'muted', text: 'Belum ada arsip ZIP aset. Pilih website di atas lalu klik "Buat Backup ZIP Sekarang".' })
    ),
    scheduleForm,
    drCard
  );
}
