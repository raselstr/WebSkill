import { createConfig } from '../src/config.js';
import { StringDecoder } from 'node:string_decoder';
import { initDatabase } from '../src/db/database.js';
import { appendAuditLog } from '../src/db/auditLog.js';
import { validateUsername, validatePasswordStrength } from '../src/security/validators.js';
import { hashPassword } from '../src/security/crypto.js';

if (!process.stdin.isTTY || !process.stdout.isTTY || typeof process.stdin.setRawMode !== 'function') {
  console.error('Jalankan langsung di terminal interaktif agar password tidak tampil atau masuk ke riwayat shell.');
  process.exit(1);
}

const username = String(process.argv[2] || '').trim();
if (!validateUsername(username)) {
  console.error('Pemakaian: node scripts/reset-admin-password.js USERNAME');
  process.exit(1);
}

function readHidden(label) {
  return new Promise((resolve, reject) => {
    const input = process.stdin;
    let value = '';
    const decoder = new StringDecoder('utf8');
    process.stdout.write(label);
    input.setRawMode(true);
    input.resume();
    const onData = (buffer) => {
      for (const character of decoder.write(buffer)) {
        if (character === '\u0003') {
          input.off('data', onData);
          input.setRawMode(false);
          process.stdout.write('\n');
          reject(new Error('Dibatalkan'));
          return;
        }
        if (character === '\r' || character === '\n') {
          input.off('data', onData);
          input.setRawMode(false);
          process.stdout.write('\n');
          resolve(value);
          return;
        }
        if (character === '\u007f' || character === '\b') {
          value = value.slice(0, -1);
          continue;
        }
        if (character >= ' ') value += character;
      }
    };
    input.on('data', onData);
  });
}

let db;
try {
  const newPassword = await readHidden('Password baru (tidak ditampilkan): ');
  const confirmation = await readHidden('Ulangi password baru: ');
  if (newPassword !== confirmation) throw new Error('Kedua password tidak sama');
  const strength = validatePasswordStrength(newPassword);
  if (!strength.ok) throw new Error(strength.reason);

  db = await initDatabase(createConfig());
  const user = await db.prepare('SELECT id, username, role FROM users WHERE LOWER(username) = LOWER(?)').get(username);
  if (!user || user.role !== 'admin') throw new Error('Akun admin tidak ditemukan; tidak ada perubahan yang dilakukan');

  await db.transaction(async (tx) => {
    await tx.prepare('UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?')
      .run(hashPassword(newPassword), user.id);
    await tx.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
  });
  await appendAuditLog(db, {
    actorUsername: 'local-console', actorRole: 'system', ipAddress: '127.0.0.1',
    action: 'auth.admin_password_reset', targetType: 'user', targetId: String(user.id),
    details: { username: user.username, sessionsRevoked: true },
  });
  console.log(`Password akun admin ${user.username} berhasil direset. Semua sesi lama sudah dikeluarkan; silakan login kembali.`);
} catch (err) {
  console.error(`Reset password gagal: ${err.message}`);
  process.exitCode = 1;
} finally {
  await db?.close();
}
