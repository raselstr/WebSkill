import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateSafeHttpUrl,
  validateReadOnlySql,
  validateContainerName,
  validatePgIdentifier,
  isValidIpOrCidr,
  isProtectedIp,
  maskEnvEntries,
} from '../src/security/validators.js';

test('validateSafeHttpUrl blocks SSRF metadata and non-HTTP schemes', () => {
  assert.equal(validateSafeHttpUrl('https://portal.example.id/health').ok, true);
  assert.equal(validateSafeHttpUrl('http://169.254.169.254/latest/meta-data/').ok, false);
  assert.equal(validateSafeHttpUrl('file:///etc/passwd').ok, false);
  assert.equal(validateSafeHttpUrl('javascript:alert(1)').ok, false);
});

test('validateReadOnlySql strictly permits read-only queries and blocks mutating/dangerous SQL', () => {
  assert.equal(validateReadOnlySql('SELECT id, name FROM users LIMIT 10;').ok, true);
  assert.equal(validateReadOnlySql('EXPLAIN SELECT * FROM orders').ok, true);
  assert.equal(validateReadOnlySql('WITH x AS (SELECT 1) SELECT * FROM x').ok, true);

  assert.equal(validateReadOnlySql('DELETE FROM users;').ok, false);
  assert.equal(validateReadOnlySql('SELECT 1; DROP TABLE users;').ok, false);
  assert.equal(validateReadOnlySql("SELECT * FROM users /* comment */ ; COPY users TO PROGRAM 'id'").ok, false);
  assert.equal(validateReadOnlySql("SELECT pg_read_file('/etc/passwd')").ok, false);
});

test('command and identifier validators reject shell injection characters', () => {
  assert.equal(validateContainerName('perjadin-web_1.0'), true);
  assert.equal(validateContainerName('web; rm -rf /'), false);
  assert.equal(validatePgIdentifier('perjadin_apps'), true);
  assert.equal(validatePgIdentifier('db"; DROP TABLE x; --'), false);
  assert.equal(isValidIpOrCidr('203.0.113.10/24'), true);
  assert.equal(isValidIpOrCidr('203.0.113.10; id'), false);
  assert.equal(isProtectedIp('127.0.0.1'), true);
  assert.equal(isProtectedIp('203.0.113.10'), false);
});

test('maskEnvEntries hides passwords, keys, and DSN URLs', () => {
  const masked = maskEnvEntries([
    'PORT=8000',
    'POSTGRES_PASSWORD=supersecret',
    'DATABASE_URL=postgres://user:pass@postgres:5432/app',
    'SECRET_KEY=abc123',
  ]);
  assert.equal(masked[0], 'PORT=8000');
  assert.ok(masked[1].includes('disembunyikan'));
  assert.ok(masked[2].includes('disembunyikan'));
  assert.ok(masked[3].includes('disembunyikan'));
});
