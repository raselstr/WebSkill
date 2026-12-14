import fs from 'node:fs';
import zlib from 'node:zlib';
import { once } from 'node:events';
import { Transform, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

const SIG_LFH = 0x04034b50;
const SIG_DD = 0x08074b50;
const SIG_CD = 0x02014b50;
const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_EOCD = 0x06064b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;

const FLAG_DATA_DESCRIPTOR = 0x0008;
const FLAG_UTF8 = 0x0800;
const METHOD_STORE = 0;
const METHOD_DEFLATE = 8;

const PRECOMPRESSED_EXT_RE = /\.(?:jpe?g|png|webp|gif|heic|avif|zip|rar|7z|gz|bz2|xz|zst|mp4|mov|mkv|avi|mp3|aac|ogg|woff2)$/i;

export function shouldCompressEntry(name) {
  return !PRECOMPRESSED_EXT_RE.test(String(name || ''));
}

export function sanitizeZipEntryName(rawName) {
  const normalized = String(rawName || '')
    .replaceAll('\\', '/')
    .replace(/^\/+/, '');
  const safeParts = normalized
    .split('/')
    .filter((seg) => seg && seg !== '.' && seg !== '..');
  return safeParts.join('/');
}

function toDosDateTime(dateInput) {
  const d = dateInput instanceof Date && !Number.isNaN(dateInput.getTime()) ? dateInput : new Date();
  const year = Math.min(2107, Math.max(1980, d.getFullYear()));
  const month = d.getMonth() + 1;
  const day = d.getDate();
  const hours = d.getHours();
  const minutes = d.getMinutes();
  const seconds = Math.floor(d.getSeconds() / 2);
  const dosTime = (hours << 11) | (minutes << 5) | seconds;
  const dosDate = ((year - 1980) << 9) | (month << 5) | day;
  return { dosTime, dosDate };
}

function buildZip64Extra({ uncompressedSize, compressedSize, localHeaderOffset, includeUncompressed = true, includeCompressed = true, includeOffset = false }) {
  const parts = [];
  if (includeUncompressed) {
    const b = Buffer.allocUnsafe(8);
    b.writeBigUInt64LE(BigInt(uncompressedSize), 0);
    parts.push(b);
  }
  if (includeCompressed) {
    const b = Buffer.allocUnsafe(8);
    b.writeBigUInt64LE(BigInt(compressedSize), 0);
    parts.push(b);
  }
  if (includeOffset) {
    const b = Buffer.allocUnsafe(8);
    b.writeBigUInt64LE(BigInt(localHeaderOffset), 0);
    parts.push(b);
  }
  if (parts.length === 0) return Buffer.alloc(0);
  const payload = Buffer.concat(parts);
  const hdr = Buffer.allocUnsafe(4);
  hdr.writeUInt16LE(0x0001, 0);
  hdr.writeUInt16LE(payload.length, 2);
  return Buffer.concat([hdr, payload]);
}

async function writeBuf(stream, buf) {
  if (!buf || buf.length === 0) return;
  if (!stream.write(buf)) {
    await once(stream, 'drain');
  }
}

/**
 * Streaming PKZIP / ZIP64 writer using Node.js native zlib.crc32 and deflateRaw.
 * Writes directly to disk with flat memory usage regardless of total archive size.
 */
export function createStreamingZipWriter(outputPath) {
  const out = fs.createWriteStream(outputPath, { mode: 0o600 });
  const outErrorPromise = new Promise((_, reject) => {
    out.once('error', reject);
  });
  outErrorPromise.catch(() => {});
  let offset = 0;
  let closed = false;
  const entries = [];
  const seenNames = new Set();

  function reserveUniqueName(rawName) {
    let base = sanitizeZipEntryName(rawName);
    if (!base) base = `unnamed-${entries.length + 1}`;
    if (!seenNames.has(base)) {
      seenNames.add(base);
      return base;
    }
    const dot = base.lastIndexOf('.');
    const stem = dot > base.lastIndexOf('/') ? base.slice(0, dot) : base;
    const ext = dot > base.lastIndexOf('/') ? base.slice(dot) : '';
    let idx = 2;
    while (seenNames.has(`${stem}_${idx}${ext}`)) idx += 1;
    const unique = `${stem}_${idx}${ext}`;
    seenNames.add(unique);
    return unique;
  }

  async function addStream({ name, stream, mtime = new Date(), compress = shouldCompressEntry(name), expectedSize = 0 }) {
    if (closed) throw new Error('ZIP writer sudah ditutup');
    const safeName = reserveUniqueName(name);
    const nameBuf = Buffer.from(safeName, 'utf8');
    const { dosTime, dosDate } = toDosDateTime(mtime);
    const method = compress ? METHOD_DEFLATE : METHOD_STORE;
    const flags = FLAG_DATA_DESCRIPTOR | FLAG_UTF8;
    const likelyZip64 = expectedSize >= 0xffffffff || offset >= 0xffffffff;
    const versionNeeded = likelyZip64 ? 45 : 20;

    const localHeaderOffset = offset;
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(SIG_LFH, 0);
    lfh.writeUInt16LE(versionNeeded, 4);
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    // crc32, compressedSize, uncompressedSize stay 0 in LFH when bit 3 Data Descriptor is set

    await writeBuf(out, lfh);
    await writeBuf(out, nameBuf);
    offset += lfh.length + nameBuf.length;

    let crc = 0;
    let uncompressedSize = 0;
    let compressedSize = 0;

    const meterIn = new Transform({
      transform(chunk, _enc, cb) {
        crc = zlib.crc32(chunk, crc);
        uncompressedSize += chunk.length;
        cb(null, chunk);
      },
    });

    const compressor = method === METHOD_DEFLATE ? zlib.createDeflateRaw({ level: 3 }) : null;

    const sink = new Writable({
      write(chunk, _enc, cb) {
        compressedSize += chunk.length;
        if (!out.write(chunk)) {
          out.once('drain', () => cb());
        } else {
          cb();
        }
      },
    });

    const stages = compressor ? [stream, meterIn, compressor, sink] : [stream, meterIn, sink];
    await Promise.race([pipeline(...stages), outErrorPromise]);
    offset += compressedSize;

    const needZip64Sizes = uncompressedSize >= 0xffffffff || compressedSize >= 0xffffffff;
    const dd = needZip64Sizes ? Buffer.allocUnsafe(24) : Buffer.allocUnsafe(16);
    dd.writeUInt32LE(SIG_DD, 0);
    dd.writeUInt32LE(crc >>> 0, 4);
    if (needZip64Sizes) {
      dd.writeBigUInt64LE(BigInt(compressedSize), 8);
      dd.writeBigUInt64LE(BigInt(uncompressedSize), 16);
    } else {
      dd.writeUInt32LE(compressedSize, 8);
      dd.writeUInt32LE(uncompressedSize, 12);
    }
    await writeBuf(out, dd);
    offset += dd.length;

    entries.push({
      name: safeName,
      nameBuf,
      method,
      flags,
      dosTime,
      dosDate,
      crc: crc >>> 0,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
    });
    return { name: safeName, uncompressedSize, compressedSize, crc: crc >>> 0 };
  }

  async function addBuffer({ name, buffer, mtime = new Date(), compress = shouldCompressEntry(name) }) {
    const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(String(buffer || ''), 'utf8');
    const { Readable } = await import('node:stream');
    return addStream({
      name,
      stream: Readable.from([buf]),
      mtime,
      compress,
      expectedSize: buf.length,
    });
  }

  async function finalize() {
    if (closed) return;
    closed = true;

    const cdStart = offset;
    let cdBytes = 0;

    for (const entry of entries) {
      const needUncomp64 = entry.uncompressedSize >= 0xffffffff;
      const needComp64 = entry.compressedSize >= 0xffffffff;
      const needOff64 = entry.localHeaderOffset >= 0xffffffff;
      const useZip64Entry = needUncomp64 || needComp64 || needOff64;
      const extra = useZip64Entry
        ? buildZip64Extra({
            uncompressedSize: entry.uncompressedSize,
            compressedSize: entry.compressedSize,
            localHeaderOffset: entry.localHeaderOffset,
            includeUncompressed: needUncomp64,
            includeCompressed: needComp64,
            includeOffset: needOff64,
          })
        : Buffer.alloc(0);

      const cd = Buffer.alloc(46);
      cd.writeUInt32LE(SIG_CD, 0);
      cd.writeUInt16LE(useZip64Entry ? 45 : 20, 4);
      cd.writeUInt16LE(useZip64Entry ? 45 : 20, 6);
      cd.writeUInt16LE(entry.flags, 8);
      cd.writeUInt16LE(entry.method, 10);
      cd.writeUInt16LE(entry.dosTime, 12);
      cd.writeUInt16LE(entry.dosDate, 14);
      cd.writeUInt32LE(entry.crc, 16);
      cd.writeUInt32LE(needComp64 ? 0xffffffff : entry.compressedSize, 20);
      cd.writeUInt32LE(needUncomp64 ? 0xffffffff : entry.uncompressedSize, 24);
      cd.writeUInt16LE(entry.nameBuf.length, 28);
      cd.writeUInt16LE(extra.length, 30);
      cd.writeUInt16LE(0, 32);
      cd.writeUInt16LE(0, 34);
      cd.writeUInt16LE(0, 36);
      cd.writeUInt32LE(0, 38);
      cd.writeUInt32LE(needOff64 ? 0xffffffff : entry.localHeaderOffset, 42);

      await writeBuf(out, cd);
      await writeBuf(out, entry.nameBuf);
      if (extra.length) await writeBuf(out, extra);
      cdBytes += cd.length + entry.nameBuf.length + extra.length;
    }

    const totalEntries = entries.length;
    const needZip64Eocd = totalEntries >= 0xffff || cdBytes >= 0xffffffff || cdStart >= 0xffffffff;

    if (needZip64Eocd) {
      const zip64EocdOffset = cdStart + cdBytes;
      const z64 = Buffer.alloc(56);
      z64.writeUInt32LE(SIG_ZIP64_EOCD, 0);
      z64.writeBigUInt64LE(44n, 4);
      z64.writeUInt16LE(45, 12);
      z64.writeUInt16LE(45, 14);
      z64.writeUInt32LE(0, 16);
      z64.writeUInt32LE(0, 20);
      z64.writeBigUInt64LE(BigInt(totalEntries), 24);
      z64.writeBigUInt64LE(BigInt(totalEntries), 32);
      z64.writeBigUInt64LE(BigInt(cdBytes), 40);
      z64.writeBigUInt64LE(BigInt(cdStart), 48);
      await writeBuf(out, z64);

      const loc = Buffer.alloc(20);
      loc.writeUInt32LE(SIG_ZIP64_LOCATOR, 0);
      loc.writeUInt32LE(0, 4);
      loc.writeBigUInt64LE(BigInt(zip64EocdOffset), 8);
      loc.writeUInt32LE(1, 16);
      await writeBuf(out, loc);
    }

    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(SIG_EOCD, 0);
    eocd.writeUInt16LE(0, 4);
    eocd.writeUInt16LE(0, 6);
    eocd.writeUInt16LE(totalEntries >= 0xffff ? 0xffff : totalEntries, 8);
    eocd.writeUInt16LE(totalEntries >= 0xffff ? 0xffff : totalEntries, 10);
    eocd.writeUInt32LE(cdBytes >= 0xffffffff ? 0xffffffff : cdBytes, 12);
    eocd.writeUInt32LE(cdStart >= 0xffffffff ? 0xffffffff : cdStart, 16);
    eocd.writeUInt16LE(0, 20);
    await writeBuf(out, eocd);

    await new Promise((resolve, reject) => {
      out.once('error', reject);
      out.end(resolve);
    });

    return { fileCount: totalEntries, bytesWritten: fs.statSync(outputPath).size };
  }

  async function abort() {
    if (closed) return;
    closed = true;
    out.destroy();
    await fs.promises.rm(outputPath, { force: true }).catch(() => {});
  }

  return { addStream, addBuffer, finalize, abort, get entryCount() { return entries.length; } };
}

function fromDosDateTime(dosTime, dosDate) {
  const year = ((dosDate >> 9) & 0x7f) + 1980;
  const month = ((dosDate >> 5) & 0x0f) - 1;
  const day = dosDate & 0x1f;
  const hours = (dosTime >> 11) & 0x1f;
  const minutes = (dosTime >> 5) & 0x3f;
  const seconds = (dosTime & 0x1f) * 2;
  return new Date(year, Math.max(0, month), Math.max(1, day), hours, minutes, seconds);
}

/**
 * Reads ZIP Central Directory entries in O(1) memory from the end of a ZIP file.
 */
export async function readZipCentralDirectory(filePath, maxEntries = 2000) {
  const fh = await fs.promises.open(filePath, 'r');
  try {
    const stat = await fh.stat();
    const fileSize = stat.size;
    if (fileSize < 22) {
      return { valid: false, reason: 'Ukuran file terlalu kecil untuk format ZIP', entries: [], entryCount: 0 };
    }

    const tailSize = Math.min(fileSize, 65557 + 20);
    const tailBuf = Buffer.allocUnsafe(tailSize);
    await fh.read(tailBuf, 0, tailSize, fileSize - tailSize);

    let eocdIdx = -1;
    for (let i = tailSize - 22; i >= 0; i -= 1) {
      if (tailBuf.readUInt32LE(i) === SIG_EOCD) {
        const commentLen = tailBuf.readUInt16LE(i + 20);
        if (i + 22 + commentLen === tailSize) {
          eocdIdx = i;
          break;
        }
      }
    }
    if (eocdIdx < 0) {
      return { valid: false, reason: 'Signature End of Central Directory (EOCD) ZIP tidak ditemukan', entries: [], entryCount: 0 };
    }

    let entryCount = tailBuf.readUInt16LE(eocdIdx + 10);
    let cdSize = tailBuf.readUInt32LE(eocdIdx + 12);
    let cdOffset = tailBuf.readUInt32LE(eocdIdx + 16);

    if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      if (eocdIdx >= 20 && tailBuf.readUInt32LE(eocdIdx - 20) === SIG_ZIP64_LOCATOR) {
        const z64Off = Number(tailBuf.readBigUInt64LE(eocdIdx - 12));
        const z64Buf = Buffer.allocUnsafe(56);
        await fh.read(z64Buf, 0, 56, z64Off);
        if (z64Buf.readUInt32LE(0) === SIG_ZIP64_EOCD) {
          entryCount = Number(z64Buf.readBigUInt64LE(32));
          cdSize = Number(z64Buf.readBigUInt64LE(40));
          cdOffset = Number(z64Buf.readBigUInt64LE(48));
        }
      }
    }

    if (cdOffset + cdSize > fileSize) {
      return { valid: false, reason: 'Offset Central Directory melebihi ukuran file ZIP', entries: [], entryCount: 0 };
    }

    const maxCdRead = Math.min(cdSize, 32 * 1024 * 1024);
    const cdBuf = Buffer.allocUnsafe(maxCdRead);
    await fh.read(cdBuf, 0, maxCdRead, cdOffset);

    const entries = [];
    let pos = 0;
    while (pos + 46 <= cdBuf.length && entries.length < maxEntries) {
      if (cdBuf.readUInt32LE(pos) !== SIG_CD) break;
      const method = cdBuf.readUInt16LE(pos + 10);
      const dosTime = cdBuf.readUInt16LE(pos + 12);
      const dosDate = cdBuf.readUInt16LE(pos + 14);
      const crc32 = cdBuf.readUInt32LE(pos + 16);
      let compressedSize = cdBuf.readUInt32LE(pos + 20);
      let uncompressedSize = cdBuf.readUInt32LE(pos + 24);
      const nameLen = cdBuf.readUInt16LE(pos + 28);
      const extraLen = cdBuf.readUInt16LE(pos + 30);
      const commentLen = cdBuf.readUInt16LE(pos + 32);
      const name = cdBuf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');

      if (extraLen >= 4 && (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff)) {
        const extra = cdBuf.subarray(pos + 46 + nameLen, pos + 46 + nameLen + extraLen);
        let ep = 0;
        while (ep + 4 <= extra.length) {
          const id = extra.readUInt16LE(ep);
          const sz = extra.readUInt16LE(ep + 2);
          if (id === 0x0001 && ep + 4 + sz <= extra.length) {
            let vp = ep + 4;
            if (uncompressedSize === 0xffffffff && vp + 8 <= ep + 4 + sz) {
              uncompressedSize = Number(extra.readBigUInt64LE(vp));
              vp += 8;
            }
            if (compressedSize === 0xffffffff && vp + 8 <= ep + 4 + sz) {
              compressedSize = Number(extra.readBigUInt64LE(vp));
            }
            break;
          }
          ep += 4 + sz;
        }
      }

      entries.push({
        name,
        method,
        crc32: crc32.toString(16).padStart(8, '0'),
        compressedSize,
        uncompressedSize,
        mtime: fromDosDateTime(dosTime, dosDate).toISOString(),
      });
      pos += 46 + nameLen + extraLen + commentLen;
    }

    return {
      valid: true,
      entryCount,
      truncated: entryCount > entries.length,
      entries,
    };
  } finally {
    await fh.close();
  }
}
