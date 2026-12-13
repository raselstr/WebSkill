import fs from 'node:fs';
import net from 'node:net';
import maxmind from 'maxmind';

let reader = null;
let state = 'database_missing';

export async function initializeGeoIp(databasePath) {
  reader = null;
  if (!databasePath || !fs.existsSync(databasePath)) {
    state = 'database_missing';
    return { ready: false, reason: 'Berkas database lokasi IP lokal belum dipasang' };
  }
  try {
    reader = await maxmind.open(databasePath);
    state = 'ready';
    return { ready: true };
  } catch (err) {
    state = 'database_invalid';
    return { ready: false, reason: `Berkas GeoIP tidak dapat dibaca: ${err.message}` };
  }
}

export function geoIpStatus() {
  return { ready: state === 'ready', state };
}

export function lookupGeoIp(address) {
  const ip = normalizeIp(address);
  const family = net.isIP(ip);
  if (!reader || !family || isPrivateAddress(ip, family)) return {};
  const match = reader.get(ip);
  if (!match) return {};
  return {
    country: match.country?.names?.en || match.registered_country?.names?.en || '',
    region: match.subdivisions?.[0]?.names?.en || '',
    city: match.city?.names?.en || '',
    latitude: Number.isFinite(match.location?.latitude) ? match.location.latitude : null,
    longitude: Number.isFinite(match.location?.longitude) ? match.location.longitude : null,
  };
}

export function normalizeIp(address) {
  const value = String(address || '').trim().replace(/^::ffff:/i, '');
  return value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value;
}

function isPrivateAddress(ip, family) {
  if (family === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const lower = ip.toLowerCase();
  return lower === '::' || lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb');
}
