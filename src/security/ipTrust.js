import { parseSafeJson } from './validators.js';

export async function getTrustedIps(db) {
  if (!db) return [];
  const row = await db.prepare("SELECT value_json FROM app_settings WHERE key = 'ip_allowlist'").get();
  const parsed = parseSafeJson(row?.value_json, []);
  return Array.isArray(parsed) ? parsed : [];
}
