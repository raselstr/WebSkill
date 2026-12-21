import { validateSafeHttpUrl, validateContainerName } from '../security/validators.js';

export async function importProxyWebsites(db, node, proxyHosts = []) {
  let added = 0;
  const now = new Date().toISOString();
  for (const host of proxyHosts) {
    if (!host.enabled) continue;
    for (const domain of host.domains || []) {
      if (!domain || domain === 'localhost') continue;
      const protocol = host.sslEnabled ? 'https' : 'http';
      const check = validateSafeHttpUrl(`${protocol}://${domain}/`);
      if (!check.ok) continue;
      const exists = await db.prepare('SELECT id, npm_proxy_id FROM websites WHERE url = ?').get(check.url);
      if (exists) {
        if (!exists.npm_proxy_id && host.id) {
          await db.prepare('UPDATE websites SET npm_proxy_id = ? WHERE id = ? AND npm_proxy_id IS NULL').run(host.id, exists.id);
        }
        continue;
      }
      const forwardHost = String(host.forwardTarget || '').replace(/^https?:\/\//, '').split(':')[0];
      const containerName = validateContainerName(forwardHost) ? forwardHost : '';
      await db.prepare(`
        INSERT INTO websites (node_id, name, url, domain, container_name, npm_proxy_id, app_type, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 'web', ?)
      `).run(node?.id || null, domain, check.url, check.domain, containerName, host.id || null, now);
      added += 1;
    }
  }
  return added;
}
