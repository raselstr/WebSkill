import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createAppServer } from '../src/server.js';
import { computeTotp } from '../src/security/crypto.js';
import { createTestConfig, hasTestDatabase } from './testDb.js';

test('Full E2E API lifecycle: setup, strict headers/CSRF, 2FA, website probe, drill, remediation, RBAC, and audit chain', { skip: !hasTestDatabase }, async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-e2e-'));

  // Spin up a mock target website server for live HTTP probing
  let mockStatusCode = 200;
  const mockSite = http.createServer((req, res) => {
    res.writeHead(mockStatusCode, {
      'Content-Type': 'text/html',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end('<html><body>Mock Target Site</body></html>');
  });
  await new Promise((r) => mockSite.listen(0, '127.0.0.1', r));
  const mockPort = mockSite.address().port;

  const testConfig = createTestConfig({ dbPath: path.join(tmpDir, 'legacy.sqlite'), backupRoot: path.join(tmpDir, 'backups') });
  const app = createAppServer({
    ...testConfig,
    port: 0,
    host: '127.0.0.1',
    disableBackgroundLoop: true,
  });
  await app.start();
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;

  try {
    // 1. HTML shell serves strict CSP with dynamic nonce & Trusted Types
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get('content-security-policy');
    assert.ok(csp.includes("require-trusted-types-for 'script'"));
    assert.ok(csp.includes("frame-ancestors 'none'"));
    assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');
    const htmlText = await htmlRes.text();
    assert.equal(htmlText.includes('__AEGIS_NONCE__'), false);

    // 2. Setup status requires setup
    const st0 = await (await fetch(`${baseUrl}/api/auth/status`)).json();
    assert.equal(st0.needsSetup, true);

    // Weak password rejected
    const weakSetup = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', displayName: 'Admin', password: 'weak' }),
    });
    assert.equal(weakSetup.status, 400);

    // Valid setup succeeds & sets HttpOnly cookie
    const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', displayName: 'Super Admin', password: 'StrongAdminPassword99' }),
    });
    assert.equal(setupRes.status, 201);
    const setCookie = setupRes.headers.get('set-cookie');
    assert.ok(setCookie.includes('HttpOnly'));
    const cookieHeader = setCookie.split(';')[0];
    const { csrfToken } = await setupRes.json();
    assert.ok(csrfToken);

    // Second setup blocked
    const dupSetup = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'hacker', displayName: 'H', password: 'StrongAdminPassword99' }),
    });
    assert.equal(dupSetup.status, 409);

    // 3. CSRF & Fetch Metadata protection checks
    const noCsrf = await fetch(`${baseUrl}/api/drill/run`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
    });
    assert.equal(noCsrf.status, 403);

    const crossSite = await fetch(`${baseUrl}/api/overview`, {
      headers: { Cookie: cookieHeader, 'Sec-Fetch-Site': 'cross-site' },
    });
    assert.equal(crossSite.status, 403);

    // 4. Add & probe real local target website (healthy then failing 502)
    const addSite = await fetch(`${baseUrl}/api/websites`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Portal Uji', url: `http://127.0.0.1:${mockPort}/`, appType: 'django' }),
    });
    assert.equal(addSite.status, 201);
    const siteJson = await addSite.json();
    assert.equal(siteJson.website.last_status, 'healthy');

    // Simulate backend 502 failure and re-probe
    mockStatusCode = 502;
    const probeFail = await fetch(`${baseUrl}/api/websites/${siteJson.website.id}/probe`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'X-CSRF-Token': csrfToken },
    });
    const probeJson = await probeFail.json();
    assert.equal(probeJson.website.last_status, 'down');

    // 5. Run Security Drill & Remediate a simulated alert
    const drillRes = await fetch(`${baseUrl}/api/drill/run`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'X-CSRF-Token': csrfToken },
    });
    assert.equal(drillRes.status, 200);

    const alertsRes = await (await fetch(`${baseUrl}/api/alerts?status=open`, { headers: { Cookie: cookieHeader } })).json();
    const sqliAlert = alertsRes.alerts.find((a) => a.title.includes('SQL Injection'));
    assert.ok(sqliAlert);

    const remRes = await fetch(`${baseUrl}/api/remediate`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        alertId: sqliAlert.id,
        actionType: sqliAlert.autoActions[0].type,
        target: sqliAlert.autoActions[0].target,
      }),
    });
    assert.equal(remRes.status, 200);

    // 6. TOTP 2FA enrollment + Auditor RBAC enforcement
    const totpSetup = await (await fetch(`${baseUrl}/api/auth/totp/setup`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'X-CSRF-Token': csrfToken },
    })).json();
    const validCode = computeTotp(totpSetup.secret, Math.floor(Date.now() / 1000 / 30));
    const totpEnable = await fetch(`${baseUrl}/api/auth/totp/enable`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ totpCode: validCode }),
    });
    assert.equal(totpEnable.status, 200);

    // Create auditor user & test RBAC restriction
    const createAud = await fetch(`${baseUrl}/api/users`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'auditor1', displayName: 'Auditor', password: 'AuditorPassword99', role: 'auditor' }),
    });
    assert.equal(createAud.status, 201);

    const audLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'auditor1', password: 'AuditorPassword99' }),
    });
    const audCookie = audLogin.headers.get('set-cookie').split(';')[0];
    const { csrfToken: audCsrf } = await audLogin.json();

    const audForbidden = await fetch(`${baseUrl}/api/drill/run`, {
      method: 'POST',
      headers: { Cookie: audCookie, 'X-CSRF-Token': audCsrf },
    });
    assert.equal(audForbidden.status, 403);

    // 7. Verify Tamper-Evident Audit Chain Integrity
    const verifyRes = await (await fetch(`${baseUrl}/api/audit-logs/verify`, { headers: { Cookie: cookieHeader } })).json();
    assert.equal(verifyRes.valid, true);
    assert.ok(verifyRes.total >= 6);
  } finally {
    await app.stop();
    await app.db.dropSchema();
    await new Promise((r) => mockSite.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
