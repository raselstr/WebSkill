// Safe DOM builder — never writes untrusted HTML strings to innerHTML

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(props || {})) {
    if (val === undefined || val === null || val === false) continue;
    if (key === 'className') {
      node.className = String(val);
    } else if (key === 'text') {
      node.textContent = String(val);
    } else if (key === 'value' && ('value' in node)) {
      node.value = String(val);
    } else if (key === 'dataset' && typeof val === 'object') {
      for (const [dk, dv] of Object.entries(val)) {
        node.dataset[dk] = String(dv);
      }
    } else if (key.startsWith('on') && typeof val === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), val);
    } else if (val === true) {
      node.setAttribute(key, '');
    } else {
      node.setAttribute(key, String(val));
    }
  }
  appendChildren(node, children);
  return node;
}

function appendChildren(parent, items) {
  for (const item of items) {
    if (item === undefined || item === null || item === false) continue;
    if (Array.isArray(item)) {
      appendChildren(parent, item);
    } else if (item instanceof Node) {
      parent.appendChild(item);
    } else {
      parent.appendChild(document.createTextNode(String(item)));
    }
  }
}

export function clearAndAppend(container, ...children) {
  const frag = document.createDocumentFragment();
  appendChildren(frag, children);
  container.replaceChildren(frag);
}

export function formatTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString('id-ID', { dateStyle: 'short', timeStyle: 'medium' });
}

export function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function severityBadge(severity) {
  const map = {
    critical: ['danger', 'KRITIS'],
    high: ['danger', 'TINGGI'],
    medium: ['warn', 'SEDANG'],
    low: ['info', 'RENDAH'],
  };
  const [cls, label] = map[severity] || ['neutral', String(severity || '-').toUpperCase()];
  return el('span', { className: `badge ${cls}`, text: label });
}

export function statusBadge(status) {
  const map = {
    healthy: ['ok', 'Sehat'],
    connected: ['ok', 'Terhubung'],
    ready: ['ok', 'Siap'],
    active: ['ok', 'Aktif'],
    running: ['ok', 'Berjalan'],
    verified: ['ok', 'Terverifikasi'],
    mitigated: ['ok', 'Dimitigasi'],
    resolved: ['ok', 'Selesai'],
    degraded: ['warn', 'Terganggu'],
    acknowledged: ['warn', 'Ditinjau'],
    pending: ['neutral', 'Menunggu'],
    open: ['danger', 'Terbuka'],
    down: ['danger', 'Down / Gagal'],
    unreachable: ['danger', 'Tidak Terjangkau'],
    exited: ['danger', 'Berhenti'],
    failed: ['danger', 'Gagal'],
  };
  const [cls, label] = map[status] || ['neutral', String(status || '-')];
  return el('span', { className: `badge ${cls}`, text: label });
}

export function createResponsiveTable({ caption, columns, rows }) {
  const captionId = `cap-${Math.random().toString(36).slice(2, 9)}`;
  const table = el(
    'table',
    { className: 'responsive-table' },
    el('caption', { id: captionId, className: 'visually-hidden', text: caption }),
    el(
      'thead',
      {},
      el(
        'tr',
        {},
        columns.map((col) => el('th', { scope: 'col', text: col.label }))
      )
    ),
    el(
      'tbody',
      {},
      rows.length === 0
        ? el('tr', {}, el('td', { colspan: columns.length, className: 'muted', text: 'Belum ada data.' }))
        : rows.map((row) =>
            el(
              'tr',
              {},
              columns.map((col, idx) => {
                const cellVal = typeof col.render === 'function' ? col.render(row) : row[col.key];
                if (idx === 0) {
                  return el('th', { scope: 'row' }, cellVal);
                }
                return el('td', { 'data-label': col.label }, cellVal);
              })
            )
          )
    )
  );
  return el(
    'div',
    { tabindex: '0', role: 'region', 'aria-labelledby': captionId, className: 'table-wrapper' },
    table
  );
}
