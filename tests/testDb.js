import crypto from 'node:crypto';
import { createConfig } from '../src/config.js';

export const hasTestDatabase = Boolean(process.env.TEST_DATABASE_URL || process.env.AEGIS_DATABASE_URL);

export function createTestConfig(overrides = {}) {
  const databaseUrl = process.env.TEST_DATABASE_URL || process.env.AEGIS_DATABASE_URL;
  if (!databaseUrl) throw new Error('Set TEST_DATABASE_URL atau AEGIS_DATABASE_URL ke PostgreSQL untuk menjalankan tes database.');
  return createConfig({
    ...overrides,
    databaseUrl,
    databaseSchema: `aegis_test_${crypto.randomBytes(8).toString('hex')}`,
    masterKey: overrides.masterKey || crypto.randomBytes(32),
  });
}

export async function cleanupTestDatabase(db) {
  await db.dropSchema();
}
