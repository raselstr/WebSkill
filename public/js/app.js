import { apiFetch, setCsrfToken, setAuthHandlers } from './api.js';
import { el, clearAndAppend, severityBadge, statusBadge, formatTime } from './dom.js';
import { renderOverviewView } from './views/overviewView.js';
import { renderWebsitesView } from './views/websitesView.js';
import { renderSecurityView } from './views/securityView.js';
import { renderDatabaseView } from './views/databaseView.js';
import { renderAssetsView } from './views/assetsView.js';
import { renderInfraView } from './views/infraView.js';
import { renderPlaybooksView } from './views/playbooksView.js';
import { renderSettingsView } from './views/settingsView.js';
import { renderLiveView } from './views/liveView.js';

const VIEW_META = {
  overview: { title: 'Ringkasan Keamanan', subtitle: 'Status kesehatan website, ancaman siber, database, dan container secara real-time.', render: renderOverviewView },
  live: { title: 'Live Website & Pengunjung', subtitle: 'Pantau koneksi website dan pengunjung yang tercatat selama 24 jam terakhir.', render: renderLiveView },
  websites: { title: 'Website & Nginx/NPM', subtitle: 'Kelola seluruh website, pantau uptime, SSL, HTTP error, dan hardening Nginx Proxy Manager.', render: renderWebsitesView },
  security: { title: 'Ancaman & Serangan', subtitle: 'Deteksi SQLi, XSS, pemindai .env, brute-force, serta panduan manual & blokir otomatis.', render: renderSecurityView },
  database: { title: 'Database & Anti-Theft', subtitle: 'Pantau pencurian/eksfiltrasi PostgreSQL & Redis, aktifitas query, role, SQL inspector, dan backup terverifikasi.', render: renderDatabaseView },
  assets: { title: 'Backup Aset & Foto (.zip)', subtitle: 'Buat, verifikasi, dan unduh arsip ZIP file PDF, dokumen, serta foto dari seluruh website sekaligus atau per aplikasi.', render: renderAssetsView },
  infra: { title: 'Docker, npm & Server', subtitle: 'Kontrol container Docker, audit dependensi Node.js/npm & Django, serta metrik firewall/SSH host.', render: renderInfraView },
  playbooks: { title: 'Otomatisasi & Playbook', subtitle: 'Atur aturan mitigasi otomatis, mode dry-run, allowlist IP aman, dan riwayat eksekusi.', render: renderPlaybooksView },
  settings: { title: 'Node, 2FA & Audit Log', subtitle: 'Konfigurasi server node lokal/SSH, pengguna RBAC, TOTP 2FA, tema, dan verifikasi audit log.', render: renderSettingsView },
};

export const appState = {
  user: null,
  currentView: 'overview',
  viewCleanup: null,
};

const authShell = document.getElementById('auth-shell');
const appShell = document.getElementById('app-shell');
const setupForm = document.getElementById('setup-form');
const loginForm = document.getElementById('login-form');
const authError = document.getElementById('auth-error');
const viewRoot = document.getElementById('view-root');
const mainHeading = document.getElementById('main-heading');
const mainSubtitle = document.getElementById('main-subtitle');
const toastRegion = document.getElementById('toast-region');
const ariaAnnouncer = document.getElementById('aria-announcer');

const incidentDialog = document.getElementById('incident-dialog');
const incidentDialogBody = document.getElementById('incident-dialog-body');
const logsDialog = document.getElementById('logs-dialog');
const logsDialogBody = document.getElementById('logs-dialog-body');
const logsDialogTitle = document.getElementById('logs-dialog-title');
const confirmDialog = document.getElementById('confirm-dialog');
const confirmDialogMsg = document.getElementById('confirm-dialog-message');
const stepupDialog = document.getElementById('stepup-dialog');
const stepupForm = document.getElementById('stepup-form');
const stepupPwGroup = document.getElementById('stepup-password-group');
const stepupTotpGroup = document.getElementById('stepup-totp-group');
const stepupPwInput = document.getElementById('stepup-password');
const stepupTotpInput = document.getElementById('stepup-totp');
let websiteHealthTimer = null;
let websiteHealthPolling = false;
let previousDownWebsiteIds = null;
let previousWebsiteIssueIds = null;
let previousMonitoredWebsiteCount = 0;

// Reset dialog returnValue on close (per modern-web-guidance dialog rule)
for (const dlg of [incidentDialog, logsDialog, confirmDialog, stepupDialog]) {
  dlg.addEventListener('close', () => {
    dlg.returnValue = '';
  });
}

// Toast Notification Helper (popover="manual" + ariaNotify / live region fallback)
export function showToast(message, variant = 'info') {
  const toast = el(
    'div',
    { popover: 'manual', className: `toast-item ${variant}` },
    el('span', { text: message }),
    el('button', {
      type: 'button',
      className: 'btn-secondary btn-sm',
      text: 'Tutup',
      onClick: () => {
        try {
          toast.hidePopover();
        } catch {
          // ignore
        }
        toast.remove();
      },
    })
  );
  toastRegion.appendChild(toast);
  try {
    toast.showPopover();
  } catch {
    // Fallback if popover unsupported
  }

  if (typeof document.ariaNotify === 'function') {
    document.ariaNotify(message);
  } else {
    ariaAnnouncer.textContent = message;
  }

  let paused = false;
  toast.addEventListener('focusin', () => { paused = true; });
  toast.addEventListener('focusout', () => { paused = false; });
  const timer = setInterval(() => {
    if (!paused) {
      clearInterval(timer);
      try { toast.hidePopover(); } catch {}
      toast.remove();
    }
  }, 5500);
}

async function pollWebsiteHealth() {
  if (websiteHealthPolling) return;
  websiteHealthPolling = true;
  try {
    const health = await apiFetch('/api/website-health');
    const downSites = health.issues.filter((site) => site.last_status === 'down');
    const downIds = new Set(downSites.map((site) => Number(site.id)));
    const issueIds = new Set(health.issues.map((site) => Number(site.id)));
    const newlyDown = previousDownWebsiteIds === null
      ? downSites
      : downSites.filter((site) => !previousDownWebsiteIds.has(Number(site.id)));
    const newlyDegraded = health.issues.filter((site) => site.last_status === 'degraded' &&
      (previousWebsiteIssueIds === null || !previousWebsiteIssueIds.has(Number(site.id))));
    const allAffected = health.monitored > 0 && health.issues.length === health.monitored;
    const allWereAffected = health.monitored === previousMonitoredWebsiteCount &&
      previousMonitoredWebsiteCount > 0 && previousWebsiteIssueIds?.size === previousMonitoredWebsiteCount;
    let notification = '';
    let notificationVariant = downSites.length ? 'danger' : 'warn';
    if (allAffected && !allWereAffected) {
      notification = downSites.length === health.monitored
        ? `Semua ${health.monitored} website yang dipantau tidak dapat diakses. Buka Website & Solusi untuk diagnosis dan pemulihan.`
        : `Semua ${health.monitored} website yang dipantau mengalami kendala; ${downSites.length} tidak dapat diakses. Buka Website & Solusi untuk diagnosis.`;
    } else if (newlyDown.length) {
      const names = newlyDown.slice(0, 4).map((site) => site.name).join(', ');
      const remaining = newlyDown.length > 4 ? `, dan ${newlyDown.length - 4} lainnya` : '';
      notification = `Website tidak dapat diakses: ${names}${remaining}. Buka Website & Solusi untuk diagnosis.`;
    } else if (newlyDegraded.length) {
      const names = newlyDegraded.slice(0, 4).map((site) => `${site.name} (HTTP ${site.last_http_code || '4xx'})`).join(', ');
      const remaining = newlyDegraded.length > 4 ? `, dan ${newlyDegraded.length - 4} lainnya` : '';
      notification = `Website merespons dengan kendala: ${names}${remaining}. Buka Website & Solusi untuk pemeriksaan.`;
      notificationVariant = 'warn';
    }

    if (notification && document.querySelector('dialog[open]')) {
      return;
    }
    previousDownWebsiteIds = downIds;
    previousWebsiteIssueIds = issueIds;
    previousMonitoredWebsiteCount = health.monitored;
    if (notification) showToast(notification, notificationVariant);
  } catch {
    // Keep the app usable if a periodic availability check fails.
  } finally {
    websiteHealthPolling = false;
  }
}

function startWebsiteHealthPolling() {
  if (websiteHealthTimer) clearInterval(websiteHealthTimer);
  previousDownWebsiteIds = null;
  previousWebsiteIssueIds = null;
  previousMonitoredWebsiteCount = 0;
  pollWebsiteHealth();
  websiteHealthTimer = setInterval(pollWebsiteHealth, 30000);
}

function stopWebsiteHealthPolling() {
  if (websiteHealthTimer) clearInterval(websiteHealthTimer);
  websiteHealthTimer = null;
  previousDownWebsiteIds = null;
  previousWebsiteIssueIds = null;
  previousMonitoredWebsiteCount = 0;
}

export function confirmAction(message) {
  return new Promise((resolve) => {
    confirmDialogMsg.textContent = message;
    const onClose = () => {
      const accepted = confirmDialog.returnValue === 'confirm';
      confirmDialog.returnValue = '';
      resolve(accepted);
    };
    confirmDialog.addEventListener('close', onClose, { once: true });
    confirmDialog.showModal();
  });
}

function promptStepUp(totpEnabled) {
  return new Promise((resolve) => {
    stepupPwInput.value = '';
    stepupTotpInput.value = '';
    stepupPwGroup.hidden = Boolean(totpEnabled);
    stepupTotpGroup.hidden = !totpEnabled;

    const cleanup = () => {
      stepupForm.removeEventListener('submit', onSubmit);
      document.getElementById('stepup-cancel-btn').removeEventListener('click', onCancel);
    };
    const onSubmit = (e) => {
      e.preventDefault();
      const payload = totpEnabled
        ? { confirmTotp: stepupTotpInput.value.trim() }
        : { confirmPassword: stepupPwInput.value };
      cleanup();
      stepupDialog.close('verify');
      resolve(payload);
    };
    const onCancel = () => {
      cleanup();
      stepupDialog.close('cancel');
      resolve(null);
    };
    stepupForm.addEventListener('submit', onSubmit);
    document.getElementById('stepup-cancel-btn').addEventListener('click', onCancel);
    stepupDialog.showModal();
  });
}

export function openLogsDialog(title, content) {
  logsDialogTitle.textContent = title;
  clearAndAppend(
    logsDialogBody,
    el('pre', { role: 'region', 'aria-label': title, tabindex: '0' }, el('code', { text: content || 'Kosong.' }))
  );
  logsDialog.showModal();
}

function remediationWarning(actionType) {
  const warnings = {
    BLOCK_IP_FIREWALL: 'Memblokir alamat ini pada firewall dan blocklist Nginx. Jika alamat ini milik Anda atau jaringan kantor, Anda dapat kehilangan akses.',
    BLOCK_IP_NPM: 'Memblokir alamat ini pada semua website yang dilayani Nginx Proxy Manager. Pastikan alamat ini bukan milik pengguna sah, kantor, VPN, atau pemantau resmi.',
    BLOCK_PORT_UFW: 'Menutup port pada firewall. Port yang dipakai SSH dan dashboard dilindungi otomatis, tetapi layanan lain yang memakai port ini akan tidak dapat diakses.',
    RESTART_CONTAINER: 'Menghentikan lalu menyalakan ulang container. Aplikasi di dalamnya akan terputus sementara dan permintaan yang sedang berjalan bisa gagal.',
    RECOVER_WEBSITE: 'Menguji website terlebih dahulu, me-restart container yang sudah terhubung hanya jika website masih gagal, lalu memeriksa kembali aksesnya. Pengguna dapat mengalami gangguan singkat selama restart.',
    TERMINATE_DB_SESSION: 'Memutus koneksi database yang dipilih. Transaksi yang belum selesai dapat gagal atau dibatalkan.',
    LOCK_DB_ROLE: 'Melarang role database ini untuk login. Aplikasi yang memakai role tersebut bisa gagal terhubung.',
    TRIGGER_EMERGENCY_BACKUP: 'Membaca database dan menulis berkas backup. Proses dapat memakai CPU, disk, dan jaringan sesuai ukuran database.',
    APPLY_NGINX_HARDENING: 'Menulis snippet konfigurasi lalu menguji dan memuat ulang Nginx. Koneksi aktif dapat tersambung ulang; konfigurasi yang gagal diuji tidak boleh dimuat.',
    FIX_ENV_PERMISSIONS: 'Mengubah izin berkas .env menjadi hanya dapat dibaca pemiliknya. Proses lain yang membutuhkan berkas tersebut mungkin kehilangan akses.',
  };
  return warnings[actionType] || 'Aksi ini mengubah sistem atau layanan pada node yang dipilih. Periksa bukti dan target sebelum melanjutkan.';
}

export function openIncidentDialog(alert, onUpdated) {
  const evidence = alert.technicalEvidence || {};
  const evidenceText = JSON.stringify(evidence, null, 2);
  const manualSteps = Array.isArray(alert.manualSteps) ? alert.manualSteps : [];
  const autoActions = Array.isArray(alert.autoActions) ? alert.autoActions : [];
  const classificationLabels = {
    possible_exposure: 'Potensi akses file sensitif',
    blocked_or_missing_probe: 'Percobaan ditolak / file tidak ditemukan',
    exploit_attempt: 'Indikasi percobaan eksploitasi',
    suspicious_request: 'Pola perlu ditinjau',
    scanner_activity: 'Aktivitas pemindai',
  };
  const confidenceLabels = { high: 'Bukti kuat', medium: 'Perlu ditinjau', low: 'Sinyal lemah' };
  const classification = classificationLabels[evidence.classification] || '';
  const confidence = confidenceLabels[evidence.confidence] || '';
  const alertTone = ['critical', 'high'].includes(alert.severity) ? 'critical' : alert.severity === 'medium' ? 'warn' : '';
  const interpretation = evidence.classification === 'possible_exposure'
    ? 'HTTP 200 belum membuktikan isi file sensitif berhasil dibaca. Periksa respons dan log aset sebelum menyimpulkan kebocoran.'
    : evidence.classification === 'blocked_or_missing_probe'
      ? 'Semua permintaan yang cocok mendapat respons 4xx. Ini menunjukkan percobaan atau file yang tidak ada, bukan bukti akses berhasil.'
      : evidence.classification === 'exploit_attempt'
        ? 'Pola permintaan cocok dengan payload eksploitasi. Log akses tidak membuktikan apakah aplikasi rentan atau data berhasil diambil.'
        : evidence.classification === 'scanner_activity'
          ? 'User-agent menunjukkan alat pemindai. Pemindaian saja tidak membuktikan pencurian atau kompromi.'
          : evidence.classification === 'suspicious_request'
            ? 'Ada pola tidak biasa, tetapi buktinya belum cukup untuk menyatakan serangan atau memblokir otomatis.'
            : '';

  const hasWebsiteRecovery = autoActions.some((act) => act.type === 'RECOVER_WEBSITE');
  const dryRunCheck = el('input', { type: 'checkbox', id: 'rem-dryrun-chk', checked: !hasWebsiteRecovery });
  const dryRunWrap = el(
    'label',
    { className: 'checkbox-row' },
    dryRunCheck,
    el('span', { text: 'Coba dulu (Dry-Run). Perintah hanya disimulasikan dan tidak mengubah server.' })
  );
  const resultBox = el('div', { className: 'alert-banner ok', hidden: true, role: 'status', 'aria-live': 'polite' });

  const actionButtons = autoActions.map((act) =>
    el('button', {
      type: 'button',
      className: act.risk === 'high' ? 'btn-danger' : 'btn-primary',
      text: act.label,
      onClick: async (event) => {
        const actionButton = event.currentTarget;
        const dryRun = dryRunCheck.checked;
        if (!dryRun && !alert.is_simulation) {
          const warning = remediationWarning(act.type);
          const ok = await confirmAction(`PERUBAHAN LANGSUNG\n\n${warning}\n\nTarget: ${act.target}\n\nLanjutkan hanya jika target dan dampaknya sudah Anda periksa.`);
          if (!ok) return;
        }
        actionButton.disabled = true;
        actionButton.setAttribute('aria-busy', 'true');
        const startedAt = performance.now();
        resultBox.hidden = false;
        resultBox.className = 'alert-banner info remediation-progress';
        resultBox.setAttribute('role', 'status');
        resultBox.setAttribute('aria-live', 'polite');
        clearAndAppend(
          resultBox,
          el('strong', { text: 'Perintah sedang dijalankan' }),
          el('p', { text: 'Menunggu server menyelesaikan tindakan dan mengirim hasilnya…' }),
          el('progress', { className: 'remediation-progress-bar', 'aria-label': 'Perintah sedang diproses' })
        );
        try {
          const res = await apiFetch('/api/remediate', {
            method: 'POST',
            body: { alertId: alert.id, actionType: act.type, target: act.target, dryRun },
          });
          resultBox.hidden = false;
          const succeeded = res.status === 'success';
          const simulated = Boolean(res.dryRun || alert.is_simulation);
          const resultTone = !succeeded ? 'critical' : simulated ? 'warn' : 'ok';
          const resultTitle = !succeeded
            ? 'Tindakan gagal'
            : simulated
              ? 'Simulasi selesai'
              : 'Tindakan penyelamatan selesai';
          const resultMessage = !succeeded
            ? 'Perubahan belum berhasil diterapkan. Insiden tetap perlu ditangani; detail kegagalan ada di bawah.'
            : simulated
              ? 'Ini hanya simulasi. Server belum diubah dan insiden belum ditangani.'
              : 'Aksi berhasil diterapkan pada server dan insiden ditandai Ditangani (Mitigated). Jalankan pemindaian ulang untuk memastikan masalah tidak muncul kembali.';
          resultBox.className = `alert-banner ${resultTone}`;
          resultBox.setAttribute('role', succeeded ? 'status' : 'alert');
          resultBox.setAttribute('aria-live', succeeded ? 'polite' : 'assertive');
          clearAndAppend(
            resultBox,
            el('strong', { text: resultTitle }),
            el('p', { text: resultMessage }),
            el('p', { className: 'muted', text: `Waktu proses: ${((performance.now() - startedAt) / 1000).toFixed(1)} detik.` }),
            succeeded && !simulated
              ? el('p', { className: 'muted', text: 'Catatan tersimpan di Otomatisasi & Playbook → Riwayat Eksekusi Remediasi.' })
              : null,
            el('code', { text: res.commandPreview }),
            el('pre', { text: res.outputText })
          );
          showToast(succeeded ? resultTitle : 'Tindakan gagal; periksa detail insiden.', succeeded ? (simulated ? 'info' : 'ok') : 'danger');
          if (onUpdated) onUpdated();
        } catch (err) {
          resultBox.hidden = false;
          resultBox.className = 'alert-banner critical';
          resultBox.setAttribute('role', 'alert');
          resultBox.setAttribute('aria-live', 'assertive');
          clearAndAppend(
            resultBox,
            el('strong', { text: 'Tindakan gagal' }),
            el('p', { text: 'Server tidak mengonfirmasi penyelesaian. Insiden belum ditandai selesai.' }),
            el('pre', { text: err.message })
          );
        } finally {
          actionButton.disabled = false;
          actionButton.removeAttribute('aria-busy');
        }
      },
    })
  );

  clearAndAppend(
    incidentDialogBody,
    el(
      'div',
      { className: 'btn-row' },
      severityBadge(alert.severity),
      statusBadge(alert.status),
      alert.is_simulation ? el('span', { className: 'badge warn', text: 'SIMULASI DRILL' }) : null,
      el('span', { className: 'muted', text: `Aset: ${alert.asset_name} • Terdeteksi ${alert.occurrence_count}x • Terakhir: ${formatTime(alert.last_seen_at)}` })
    ),
    el(
      'div',
      { className: `alert-banner ${alertTone}`.trim() },
      classification ? el('div', { className: 'btn-row' }, el('span', { className: `badge ${evidence.confidence === 'high' ? 'danger' : evidence.confidence === 'medium' ? 'warn' : 'neutral'}`, text: classification }), el('span', { className: 'muted', text: confidence })) : null,
      el('strong', { text: alert.title }),
      el('p', { text: alert.summary }),
      interpretation ? el('p', { className: 'muted', text: interpretation }) : null
    ),
    alert.impact_description
      ? el('section', {}, el('h2', { text: 'Dampak Keamanan & Operasional' }), el('p', { text: alert.impact_description }))
      : null,
    el(
      'section',
      {},
      el('h2', { text: 'Bukti Teknis Rinci' }),
      el('pre', { tabindex: '0', role: 'region', 'aria-label': 'Bukti teknis' }, el('code', { text: evidenceText }))
    ),
    el(
      'section',
      {},
      el('h2', { text: 'Cara Mengatasi Secara Manual (Langkah demi Langkah)' }),
      manualSteps.length > 0
        ? el('ol', { className: 'steps-list' }, manualSteps.map((s) => el('li', { text: s })))
        : el('p', { className: 'muted', text: 'Tinjau bukti teknis di atas dan evaluasi konfigurasi aset terkait.' })
    ),
    el(
      'section',
      { className: 'card' },
      el('h2', { text: 'Tindakan Penyelamatan dari Web' }),
      el('div', { className: 'alert-banner warn' },
        el('strong', { text: 'Periksa dampak sebelum menjalankan' }),
        el('p', { text: hasWebsiteRecovery
          ? 'Pemulihan akan menguji URL, me-restart container yang terhubung hanya bila masih gagal, lalu menguji akses lagi. Konfirmasi akan diminta dan hasilnya disimpan dalam riwayat remediasi.'
          : 'Mode coba aktif saat dialog dibuka. Blokir IP NPM berlaku untuk semua website di belakang NPM. Jangan blokir IP pengguna, kantor, VPN, atau pemantau resmi. Aksi langsung meminta konfirmasi dan dicatat di audit log.' })
      ),
      autoActions.length > 0 ? dryRunWrap : null,
      autoActions.length > 0
        ? el('div', { className: 'btn-row' }, actionButtons)
        : el('p', { className: 'muted', text: alert.source === 'http' && alert.category !== 'ssl_expiry' && (evidence.containerName === null || evidence.containerName === undefined)
          ? 'Pemulihan otomatis belum bisa memilih layanan dengan aman. Hubungkan nama container aplikasi pada Website & Nginx → Container untuk Pemulihan, lalu jalankan scan ulang.'
          : 'Insiden ini membutuhkan penyesuaian konfigurasi/kode manual sesuai panduan di atas.' }),
      resultBox,
      el(
        'div',
        { className: 'btn-row' },
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: 'Tandai Ditinjau',
          onClick: async () => {
            await apiFetch(`/api/alerts/${alert.id}/status`, { method: 'PATCH', body: { status: 'acknowledged' } });
            incidentDialog.close();
            if (onUpdated) onUpdated();
            showToast('Insiden ditandai sudah ditinjau.', 'ok');
          },
        }),
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: 'Tandai Selesai (Resolved)',
          onClick: async () => {
            await apiFetch(`/api/alerts/${alert.id}/status`, { method: 'PATCH', body: { status: 'resolved' } });
            incidentDialog.close();
            if (onUpdated) onUpdated();
            showToast('Insiden ditandai selesai.', 'ok');
          },
        })
      )
    )
  );

  incidentDialog.showModal();
}

// Theme Manager (per modern-web-guidance dark-mode-toggle)
export function setThemePreference(mode) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (mode === 'light' || mode === 'dark') {
    localStorage.setItem('aegis-color-scheme', mode);
    meta.content = mode;
  } else {
    localStorage.removeItem('aegis-color-scheme');
    meta.content = 'light dark';
  }
}

document.getElementById('theme-toggle-btn').addEventListener('click', () => {
  const currentStored = localStorage.getItem('aegis-color-scheme');
  const sysDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const currentRendered = currentStored || (sysDark ? 'dark' : 'light');
  const target = currentRendered === 'dark' ? 'light' : 'dark';
  const sysCurrent = sysDark ? 'dark' : 'light';
  setThemePreference(target === sysCurrent ? 'system' : target);
});

window.addEventListener('storage', (e) => {
  if (e.key === 'aegis-color-scheme') {
    const meta = document.querySelector('meta[name="color-scheme"]');
    meta.content = e.newValue === 'light' || e.newValue === 'dark' ? e.newValue : 'light dark';
  }
});

// Password visibility toggle
for (const btn of document.querySelectorAll('.toggle-pw')) {
  btn.addEventListener('click', () => {
    const input = document.getElementById(btn.dataset.target);
    const showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    btn.setAttribute('aria-pressed', String(!showing));
    btn.textContent = showing ? 'Lihat' : 'Sembunyikan';
  });
}

// Mobile nav toggle
document.getElementById('mobile-nav-btn').addEventListener('click', (e) => {
  const sidebar = document.getElementById('sidebar-nav');
  const open = sidebar.classList.toggle('open');
  e.currentTarget.setAttribute('aria-expanded', String(open));
});

// View Navigation
export async function navigateTo(viewKey) {
  if (typeof appState.viewCleanup === 'function') appState.viewCleanup();
  appState.viewCleanup = null;
  const meta = VIEW_META[viewKey] || VIEW_META.overview;
  appState.currentView = viewKey in VIEW_META ? viewKey : 'overview';

  for (const btn of document.querySelectorAll('.nav-item')) {
    if (btn.dataset.view === appState.currentView) {
      btn.setAttribute('aria-current', 'page');
    } else {
      btn.removeAttribute('aria-current');
    }
  }
  document.getElementById('sidebar-nav').classList.remove('open');
  mainHeading.textContent = meta.title;
  mainSubtitle.textContent = meta.subtitle;
  document.title = `${meta.title} | AegisWeb Control Center`;

  clearAndAppend(viewRoot, el('p', { className: 'muted', text: 'Memuat data...' }));
  try {
    await meta.render(viewRoot, { navigateTo, showToast, confirmAction, openIncidentDialog, openLogsDialog, appState, setThemePreference });
    apiFetch('/api/access-events', { method: 'POST', body: { path: `/menu/${appState.currentView}` } }).catch(() => {});
  } catch (err) {
    clearAndAppend(viewRoot, el('div', { className: 'alert-banner critical', role: 'alert', text: `Gagal memuat tampilan: ${err.message}` }));
  }
}

document.getElementById('nav-list').addEventListener('click', (e) => {
  const btn = e.target.closest('.nav-item');
  if (btn) navigateTo(btn.dataset.view);
});

document.getElementById('scan-now-btn').addEventListener('click', async () => {
  const button = document.getElementById('scan-now-btn');
  const originalLabel = button.textContent;
  const startedAt = performance.now();
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  button.textContent = 'Pemindaian sedang berjalan…';
  try {
    await apiFetch('/api/scan-now', { method: 'POST' });
    showToast(`Pemindaian penuh selesai dalam ${((performance.now() - startedAt) / 1000).toFixed(1)} detik.`, 'ok');
    navigateTo(appState.currentView);
  } catch (err) {
    showToast(err.message, 'danger');
  } finally {
    button.disabled = false;
    button.removeAttribute('aria-busy');
    button.textContent = originalLabel;
  }
});

document.getElementById('logout-btn').addEventListener('click', async () => {
  await apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
  setCsrfToken(null);
  appState.user = null;
  await bootstrapSession();
});

// Setup & Login Forms
setupForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  authError.hidden = true;
  const fd = new FormData(setupForm);
  try {
    const res = await apiFetch('/api/auth/setup', {
      method: 'POST',
      body: { username: fd.get('username'), displayName: fd.get('displayName'), password: fd.get('password') },
    });
    setCsrfToken(res.csrfToken);
    enterApp(res.user);
  } catch (err) {
    authError.textContent = err.message;
    authError.hidden = false;
  }
});

loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  authError.hidden = true;
  const fd = new FormData(loginForm);
  try {
    const res = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: {
        username: fd.get('username'),
        password: fd.get('password'),
        totpCode: fd.get('totpCode') || '',
      },
    });
    if (res.requiresTotp) {
      document.getElementById('login-totp-group').hidden = false;
      document.getElementById('login-totp').focus();
      return;
    }
    setCsrfToken(res.csrfToken);
    enterApp(res.user);
  } catch (err) {
    authError.textContent = err.message;
    authError.hidden = false;
  }
});

function enterApp(user) {
  appState.user = user;
  authShell.hidden = true;
  appShell.hidden = false;
  document.getElementById('user-display-name').textContent = user.displayName || user.username;
  document.getElementById('user-role-badge').textContent = user.role.toUpperCase();
  startWebsiteHealthPolling();
  navigateTo(appState.currentView);
}

async function bootstrapSession() {
  setAuthHandlers({
    unauthorizedCb: () => bootstrapSession(),
    stepUpCb: promptStepUp,
  });

  const status = await apiFetch('/api/auth/status');
  if (status.authenticated) {
    setCsrfToken(status.csrfToken);
    enterApp(status.user);
  } else {
    stopWebsiteHealthPolling();
    appShell.hidden = true;
    authShell.hidden = false;
    authError.hidden = true;
    setupForm.hidden = !status.needsSetup;
    loginForm.hidden = status.needsSetup;
    document.getElementById('login-totp-group').hidden = true;
  }
}

bootstrapSession();
