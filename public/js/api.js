let csrfToken = null;
let onUnauthorized = null;
let stepUpHandler = null;

export function setCsrfToken(token) {
  csrfToken = token || null;
}

export function setAuthHandlers({ unauthorizedCb, stepUpCb }) {
  onUnauthorized = unauthorizedCb;
  stepUpHandler = stepUpCb;
}

export async function apiFetch(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = { ...(options.headers || {}) };
  if (options.body && !(options.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
  }
  if (csrfToken && method !== 'GET' && method !== 'HEAD') {
    headers['X-CSRF-Token'] = csrfToken;
  }

  const res = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    cache: 'no-store',
    body: options.body && typeof options.body !== 'string' ? JSON.stringify(options.body) : options.body,
  });

  if (res.status === 204) return null;

  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }

  if (res.status === 401 && path !== '/api/auth/login' && path !== '/api/auth/setup') {
    if (onUnauthorized) onUnauthorized();
    throw new Error(data?.error || 'Sesi berakhir. Silakan masuk kembali.');
  }

  if (res.status === 403 && data?.stepUpRequired && stepUpHandler && !options._retriedStepUp) {
    const creds = await stepUpHandler(data.totpEnabled);
    if (!creds) throw new Error('Aksi dibatalkan oleh pengguna.');
    const nextBody = { ...(options.body || {}), ...creds };
    return apiFetch(path, { ...options, body: nextBody, _retriedStepUp: true });
  }

  if (!res.ok) {
    throw new Error(data?.error || `HTTP ${res.status}`);
  }
  return data;
}
