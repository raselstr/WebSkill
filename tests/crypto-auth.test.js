import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  hashPassword,
  verifyPassword,
  encryptSecret,
  decryptSecret,
  generateTotpSecret,
  computeTotp,
  verifyTotp,
} from '../src/security/crypto.js';
import { initDatabase } from '../src/db/database.js';
import { appendAuditLog, verifyAuditChain } from '../src/db/auditLog.js';
import { createTestConfig, hasTestDatabase } from './testDb.js';

test('scrypt password hashing verifies correct password and rejects wrong one', () => {
  const hash = hashPassword('SuperStrongPass123');
  assert.ok(hash.startsWith('scrypt$'));
  assert.equal(verifyPassword('SuperStrongPass123', hash), true);
  assert.equal(verifyPassword('WrongPass123', hash), false);
});

test('AES-256-GCM encrypts and detects ciphertext tampering', () => {
  const key = crypto.randomBytes(32);
  const cipher = encryptSecret('pg_secret_password_99', key);
  assert.equal(decryptSecret(cipher, key), 'pg_secret_password_99');

  const tampered = cipher.slice(0, -2) + (cipher.endsWith('aa') ? 'bb' : 'aa');
  assert.throws(() => decryptSecret(tampered, key));
});

test('RFC 6238 TOTP generates and verifies 6-digit codes within time window', () => {
  const secret = generateTotpSecret();
  const nowMs = 1_760_000_000_000;
  const counter = Math.floor(nowMs / 1000 / 30);
  const code = computeTotp(secret, counter);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotp(secret, code, { nowMs }), true);
  assert.equal(verifyTotp(secret, '000000', { nowMs: nowMs + 900_000 }), false);
});

test('Hash-chained audit log validates intact chain and catches tampering', { skip: !hasTestDatabase }, async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-audit-'));
  const config = createTestConfig({ dbPath: path.join(tmpDir, 'legacy.sqlite') });
  const db = await initDatabase(config);

  await appendAuditLog(db, { actorUsername: 'admin', actorRole: 'admin', action: 'test.one', targetId: '1' });
  await appendAuditLog(db, { actorUsername: 'admin', actorRole: 'admin', action: 'test.two', targetId: '2' });

  const intact = await verifyAuditChain(db);
  assert.equal(intact.valid, true);
  assert.equal(intact.total, 2);

  // Tamper directly in SQLite
  await db.prepare("UPDATE audit_logs SET action = 'tampered.action' WHERE seq = 1").run();
  const broken = await verifyAuditChain(db);
  assert.equal(broken.valid, false);
  assert.equal(broken.brokenAtSeq, 1);

  await db.dropSchema();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
