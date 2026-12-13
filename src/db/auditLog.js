import { sha256Hex } from '../security/crypto.js';

const GENESIS_HASH = '0'.repeat(64);

export async function appendAuditLog(db, {
  actorUserId = null,
  actorUsername = 'system',
  actorRole = 'system',
  ipAddress = '127.0.0.1',
  action,
  targetType = 'system',
  targetId = '-',
  status = 'success',
  details = {},
}) {
  const createdAt = new Date().toISOString();
  const safeDetails = sanitizeAuditDetails(details);
  const detailsJson = JSON.stringify(safeDetails);

  return db.transaction(async (tx) => {
    await tx.prepare('SELECT pg_advisory_xact_lock(731942601)').get();
    const last = await tx.prepare('SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1').get();
    const seq = last ? last.seq + 1 : 1;
    const prevHash = last ? last.entry_hash : GENESIS_HASH;
    const canonical = `${seq}|${prevHash}|${createdAt}|${actorUsername}|${actorRole}|${ipAddress}|${action}|${targetType}|${targetId}|${status}|${detailsJson}`;
    const entryHash = sha256Hex(canonical);

    await tx.prepare(`
      INSERT INTO audit_logs (
        seq, prev_hash, entry_hash, actor_user_id, actor_username,
        actor_role, ip_address, action, target_type, target_id,
        status, details_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      seq,
      prevHash,
      entryHash,
      actorUserId,
      actorUsername,
      actorRole,
      ipAddress,
      action,
      targetType,
      String(targetId),
      status,
      detailsJson,
      createdAt
    );

    return { seq, entryHash, createdAt };
  });
}

export async function verifyAuditChain(db) {
  const rows = await db.prepare('SELECT * FROM audit_logs ORDER BY seq ASC').all();
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    if (r.seq !== i + 1) {
      return { valid: false, total: rows.length, brokenAtSeq: r.seq, reason: 'Urutan seq terputus' };
    }
    if (r.prev_hash !== expectedPrev) {
      return { valid: false, total: rows.length, brokenAtSeq: r.seq, reason: 'prev_hash tidak cocok dengan entri sebelumnya' };
    }
    const canonical = `${r.seq}|${r.prev_hash}|${r.created_at}|${r.actor_username}|${r.actor_role}|${r.ip_address}|${r.action}|${r.target_type}|${r.target_id}|${r.status}|${r.details_json}`;
    const recomputed = sha256Hex(canonical);
    if (recomputed !== r.entry_hash) {
      return { valid: false, total: rows.length, brokenAtSeq: r.seq, reason: 'entry_hash dimodifikasi / rusak' };
    }
    expectedPrev = r.entry_hash;
  }
  return { valid: true, total: rows.length, headHash: expectedPrev };
}

function sanitizeAuditDetails(details) {
  if (!details || typeof details !== 'object') return {};
  const clone = {};
  for (const [k, v] of Object.entries(details)) {
    if (/pass|secret|token|key|cipher/i.test(k)) {
      clone[k] = '[REDACTED]';
    } else if (typeof v === 'string' && v.length > 1000) {
      clone[k] = v.slice(0, 1000) + '...';
    } else {
      clone[k] = v;
    }
  }
  return clone;
}
