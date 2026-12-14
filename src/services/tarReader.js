import { PassThrough } from 'node:stream';
import { once } from 'node:events';

const BLOCK_SIZE = 512;

function readNullTerminatedUtf8(buf, start, end) {
  let stop = start;
  while (stop < end && buf[stop] !== 0) stop += 1;
  return buf.subarray(start, stop).toString('utf8');
}

function parseTarNumber(buf, start, end) {
  // GNU base-256 big-endian encoding when high bit is set (supports files > 8 GB)
  if ((buf[start] & 0x80) !== 0) {
    let val = BigInt(buf[start] & 0x7f);
    for (let i = start + 1; i < end; i += 1) {
      val = (val << 8n) | BigInt(buf[i]);
    }
    return Number(val);
  }
  const raw = readNullTerminatedUtf8(buf, start, end).trim();
  if (!raw) return 0;
  const parsed = Number.parseInt(raw, 8);
  return Number.isFinite(parsed) ? parsed : 0;
}

function parsePaxRecords(buf) {
  const records = {};
  const text = buf.toString('utf8');
  let offset = 0;
  while (offset < text.length) {
    const spaceIdx = text.indexOf(' ', offset);
    if (spaceIdx <= offset) break;
    const len = Number.parseInt(text.slice(offset, spaceIdx), 10);
    if (!Number.isFinite(len) || len <= 0) break;
    const record = text.slice(spaceIdx + 1, offset + len);
    const trimmed = record.endsWith('\n') ? record.slice(0, -1) : record;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx > 0) {
      const k = trimmed.slice(0, eqIdx);
      const v = trimmed.slice(eqIdx + 1);
      records[k] = v;
    }
    offset += len;
  }
  return records;
}

function isZeroBlock(block) {
  for (let i = 0; i < block.length; i += 1) {
    if (block[i] !== 0) return false;
  }
  return true;
}

function parseTarHeader(block) {
  const namePart = readNullTerminatedUtf8(block, 0, 100);
  const prefixPart = readNullTerminatedUtf8(block, 345, 500);
  const rawType = block[156];
  const typeflag = rawType === 0 ? '0' : String.fromCharCode(rawType);
  const mode = parseTarNumber(block, 100, 108);
  const size = parseTarNumber(block, 124, 136);
  const mtimeSec = parseTarNumber(block, 136, 148);
  const fullPath = prefixPart ? `${prefixPart}/${namePart}` : namePart;
  return { name: fullPath, typeflag, mode, size, mtime: mtimeSec > 0 ? new Date(mtimeSec * 1000) : new Date() };
}

/**
 * Streams entries from a POSIX/USTAR/PAX tar Readable stream without loading file payloads into memory.
 * @param {import('node:stream').Readable} readable
 * @param {(header: {name: string, typeflag: string, mode: number, size: number, mtime: Date}, stream: import('node:stream').Readable) => Promise<void>} onEntry
 */
export async function parseTarStream(readable, onEntry) {
  const chunks = [];
  let bufferedBytes = 0;

  function pushChunk(buf) {
    if (buf.length === 0) return;
    chunks.push(buf);
    bufferedBytes += buf.length;
  }

  function consumeExact(n) {
    if (bufferedBytes < n) return null;
    if (chunks.length > 0 && chunks[0].length >= n) {
      const first = chunks[0];
      const out = first.subarray(0, n);
      if (first.length === n) chunks.shift();
      else chunks[0] = first.subarray(n);
      bufferedBytes -= n;
      return out;
    }
    const out = Buffer.allocUnsafe(n);
    let written = 0;
    while (written < n) {
      const head = chunks[0];
      const need = n - written;
      if (head.length <= need) {
        head.copy(out, written);
        written += head.length;
        chunks.shift();
      } else {
        head.copy(out, written, 0, need);
        chunks[0] = head.subarray(need);
        written += need;
      }
    }
    bufferedBytes -= n;
    return out;
  }

  function drainAvailable(maxBytes) {
    const take = Math.min(maxBytes, bufferedBytes);
    if (take <= 0) return null;
    return consumeExact(take);
  }

  let state = 'header'; // 'header' | 'meta' | 'file' | 'padding'
  let paxGlobal = {};
  let paxNext = {};
  let gnuLongName = '';
  let currentMeta = null;
  let remaining = 0;
  let paddingRemaining = 0;
  let metaChunks = [];
  let currentStream = null;
  let currentEntryPromise = null;
  let zeroBlocks = 0;
  let endedByEof = false;

  async function processBuffered() {
    while (!endedByEof) {
      if (state === 'header') {
        const block = consumeExact(BLOCK_SIZE);
        if (!block) return;
        if (isZeroBlock(block)) {
          zeroBlocks += 1;
          if (zeroBlocks >= 2) {
            endedByEof = true;
            return;
          }
          continue;
        }
        zeroBlocks = 0;

        const header = parseTarHeader(block);
        if (header.typeflag === 'x' || header.typeflag === 'g' || header.typeflag === 'L' || header.typeflag === 'K') {
          currentMeta = header;
          remaining = header.size;
          paddingRemaining = (BLOCK_SIZE - (header.size % BLOCK_SIZE)) % BLOCK_SIZE;
          metaChunks = [];
          state = 'meta';
          continue;
        }

        const mergedPax = { ...paxGlobal, ...paxNext };
        paxNext = {};
        if (gnuLongName) {
          header.name = gnuLongName;
          gnuLongName = '';
        }
        if (mergedPax.path) header.name = mergedPax.path;
        if (mergedPax.size !== undefined) {
          const paxSize = Number(mergedPax.size);
          if (Number.isFinite(paxSize) && paxSize >= 0) header.size = paxSize;
        }
        if (mergedPax.mtime !== undefined) {
          const paxMtime = Number(mergedPax.mtime);
          if (Number.isFinite(paxMtime) && paxMtime > 0) header.mtime = new Date(paxMtime * 1000);
        }

        const isRegular = header.typeflag === '0' || header.typeflag === '';
        remaining = header.size;
        paddingRemaining = (BLOCK_SIZE - (header.size % BLOCK_SIZE)) % BLOCK_SIZE;

        if (!isRegular) {
          // Non-regular entries (directories, symlinks, etc.) can still carry payload bytes to skip
          if (remaining > 0) {
            state = 'skip';
          } else if (paddingRemaining > 0) {
            state = 'padding';
          }
          continue;
        }

        currentMeta = header;
        currentStream = new PassThrough({ highWaterMark: 64 * 1024 });
        currentEntryPromise = Promise.resolve(onEntry(header, currentStream)).catch((err) => {
          currentStream?.destroy(err);
          throw err;
        });

        if (remaining === 0) {
          currentStream.end();
          await currentEntryPromise;
          currentStream = null;
          currentEntryPromise = null;
          if (paddingRemaining > 0) state = 'padding';
          continue;
        }
        state = 'file';
        continue;
      }

      if (state === 'meta') {
        const chunk = drainAvailable(remaining);
        if (!chunk) return;
        metaChunks.push(chunk);
        remaining -= chunk.length;
        if (remaining === 0) {
          const payload = Buffer.concat(metaChunks);
          metaChunks = [];
          if (currentMeta.typeflag === 'x') {
            paxNext = { ...paxNext, ...parsePaxRecords(payload) };
          } else if (currentMeta.typeflag === 'g') {
            paxGlobal = { ...paxGlobal, ...parsePaxRecords(payload) };
          } else if (currentMeta.typeflag === 'L') {
            gnuLongName = readNullTerminatedUtf8(payload, 0, payload.length);
          }
          state = paddingRemaining > 0 ? 'padding' : 'header';
        }
        continue;
      }

      if (state === 'skip') {
        const chunk = drainAvailable(remaining);
        if (!chunk) return;
        remaining -= chunk.length;
        if (remaining === 0) {
          state = paddingRemaining > 0 ? 'padding' : 'header';
        }
        continue;
      }

      if (state === 'file') {
        const chunk = drainAvailable(remaining);
        if (!chunk) return;
        remaining -= chunk.length;
        if (currentStream && !currentStream.destroyed && !currentStream.writableEnded) {
          const ok = currentStream.write(chunk);
          if (!ok && !currentStream.destroyed) {
            await once(currentStream, 'drain');
          }
        }
        if (remaining === 0) {
          if (currentStream && !currentStream.writableEnded) currentStream.end();
          await currentEntryPromise;
          currentStream = null;
          currentEntryPromise = null;
          state = paddingRemaining > 0 ? 'padding' : 'header';
        }
        continue;
      }

      if (state === 'padding') {
        const pad = drainAvailable(paddingRemaining);
        if (!pad) return;
        paddingRemaining -= pad.length;
        if (paddingRemaining === 0) state = 'header';
      }
    }
  }

  try {
    for await (const rawChunk of readable) {
      pushChunk(Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk));
      await processBuffered();
      if (endedByEof) break;
    }
    if (currentStream && !currentStream.writableEnded) {
      currentStream.destroy(new Error('TAR stream berakhir sebelum entry selesai'));
      await currentEntryPromise?.catch(() => {});
      throw new Error('TAR stream terpotong di tengah file');
    }
  } catch (err) {
    if (currentStream && !currentStream.destroyed) currentStream.destroy(err);
    await currentEntryPromise?.catch(() => {});
    throw err;
  }
}
