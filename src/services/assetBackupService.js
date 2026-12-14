import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { parseTarStream } from './tarReader.js';
import { createStreamingZipWriter, readZipCentralDirectory, sanitizeZipEntryName } from './zipBuilder.js';
import { validateContainerName, parseSafeJson } from '../security/validators.js';
import { appendAuditLog } from '../db/auditLog.js';

const execFileAsync = promisify(execFile);

const DOCUMENT_EXTS = new Set([
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.odt', '.ods', '.odp', '.rtf', '.txt', '.csv', '.tsv', '.zip', '.rar', '.7z',
]);

const PHOTO_EXTS = new Set([
  '.jpg', '.jpeg', '.png', '.webp', '.gif', '.bmp', '.svg',
  '.heic', '.heif', '.tif', '.tiff', '.avif', '.ico',
]);

const SKIP_DIR_NAMES = new Set([
  '.git', 'node_modules', '__pycache__', 'secrets',
  'GrShaderCache', 'ShaderCache', 'GraphiteDawnCache',
  'Code Cache', 'Safe Browsing', 'component_crx_cache',
  'extensions_crx_cache', 'Cache', 'GPUCache', 'logs',
  'segmentation_platform', 'NativeMessagingHosts',
]);

const SKIP_FILE_RE = /^(?:\.env(?:\.|$)|\.aegis_master\.key$|id_rsa|id_ed25519)|\.(?:key|pem|p12|pfx|mmdb|lock|sqlite-shm|sqlite-wal)$/i;
const INFRA_CONTAINERS_RE = /^(?:postgres|.*-(?:db|database|postgres|redis)|redis|media-server|tkdd-media|project_celery|project_flower|npm|aegisweb(?:-local)?)$/i;
const ASSET_DEST_RE = /(?:^|\/)(?:media|storage|uploads?|files|attachments|\.n8n|\.sessions|html\/data)\/?$/i;

const LARGE_DATASET_BYTES = 2 * 1024 * 1024 * 1024; // 2 GB

const statsCache = new Map();
const STATS_CACHE_TTL_MS = 120_000;
const activeJobs = new Map();
let scheduledBackupRunning = false;

export function getAssetsBackupDir(config) {
  const preferred = config.assetBackupRoot || path.join(config.backupRoot, 'assets');
  const fallback = path.join(path.dirname(config.dbPath || path.join(process.cwd(), 'data', 'aegisweb.sqlite')), 'backups', 'assets');
  for (const candidate of [preferred, fallback]) {
    try {
      fs.mkdirSync(candidate, { recursive: true, mode: 0o700 });
      fs.accessSync(candidate, fs.constants.W_OK | fs.constants.R_OK);
      return candidate;
    } catch {
      // Try fallback writable location when cap_drop prevents writing to host-owned directory
    }
  }
  return preferred;
}

export function classifyAssetFile(filePath) {
  const ext = path.extname(String(filePath || '')).toLowerCase();
  if (ext === '.pdf') return 'pdf';
  if (PHOTO_EXTS.has(ext)) return 'photo';
  if (DOCUMENT_EXTS.has(ext)) return 'document';
  return 'other';
}

export function shouldIncludeRelativePath(relPath, assetFilter = 'all') {
  const clean = String(relPath || '').replaceAll('\\', '/').replace(/^\/+/, '');
  if (!clean) return false;
  const segments = clean.split('/').filter(Boolean);
  if (segments.length === 0) return false;
  for (let i = 0; i < segments.length - 1; i += 1) {
    if (SKIP_DIR_NAMES.has(segments[i])) return false;
  }
  const baseName = segments[segments.length - 1];
  if (SKIP_FILE_RE.test(baseName)) return false;
  if (assetFilter === 'documents') {
    const ext = path.extname(baseName).toLowerCase();
    return DOCUMENT_EXTS.has(ext);
  }
  if (assetFilter === 'photos') {
    const ext = path.extname(baseName).toLowerCase();
    return PHOTO_EXTS.has(ext);
  }
  return true;
}

function dockerSocketRequest(socketPath, method, apiPath, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath, path: apiPath, method }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode >= 400) {
          return reject(new Error(`Docker API ${res.statusCode}: ${raw.slice(0, 200)}`));
        }
        try {
          resolve(raw ? JSON.parse(raw) : null);
        } catch {
          resolve(raw);
        }
      });
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error('Docker socket timeout')));
    req.on('error', reject);
    req.end();
  });
}

function dockerArchiveStream(socketPath, containerName, containerPath) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: `/containers/${encodeURIComponent(containerName)}/archive?path=${encodeURIComponent(containerPath)}`,
        method: 'GET',
      },
      (res) => {
        if (res.statusCode >= 400) {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            reject(new Error(`Gagal mengambil archive Docker ${containerName}:${containerPath} (HTTP ${res.statusCode}): ${Buffer.concat(chunks).toString('utf8').slice(0, 200)}`));
          });
          return;
        }
        resolve(res);
      }
    );
    req.on('error', reject);
    req.end();
  });
}

function mapHostSourceToLocalAppsRoot(mountSource, config) {
  if (!mountSource || !config.appsScanRoot || !fs.existsSync(config.appsScanRoot)) return null;
  const idx = mountSource.indexOf('/srv/docker/apps/');
  if (idx !== -1) {
    const rel = mountSource.slice(idx + '/srv/docker/apps/'.length);
    const candidate = path.resolve(config.appsScanRoot, rel);
    if (candidate.startsWith(path.resolve(config.appsScanRoot) + path.sep) && fs.existsSync(candidate)) {
      return candidate;
    }
  }
  if (fs.existsSync(mountSource)) return mountSource;
  return null;
}

function walkLocalDirectoryStats(rootDir) {
  const stats = { totalFiles: 0, pdfCount: 0, documentCount: 0, photoCount: 0, otherCount: 0, totalBytes: 0, unreadableDirs: 0 };
  const realRoot = fs.realpathSync(rootDir);

  function walk(dir, relPrefix) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      stats.unreadableDirs += 1;
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIR_NAMES.has(entry.name)) continue;
        walk(full, rel);
        continue;
      }
      if (!entry.isFile()) continue;
      if (!shouldIncludeRelativePath(rel, 'all')) continue;
      let st;
      try {
        st = fs.statSync(full);
      } catch {
        continue;
      }
      stats.totalFiles += 1;
      stats.totalBytes += st.size;
      const cat = classifyAssetFile(entry.name);
      if (cat === 'pdf') {
        stats.pdfCount += 1;
        stats.documentCount += 1;
      } else if (cat === 'document') {
        stats.documentCount += 1;
      } else if (cat === 'photo') {
        stats.photoCount += 1;
      } else {
        stats.otherCount += 1;
      }
    }
  }

  walk(realRoot, '');
  return stats;
}

async function probeDockerContainerStats(containerName, containerPath) {
  if (!validateContainerName(containerName)) {
    return { totalFiles: 0, pdfCount: 0, documentCount: 0, photoCount: 0, otherCount: 0, totalBytes: 0, probeError: 'Nama container tidak valid' };
  }
  try {
    const { stdout } = await execFileAsync(
      'docker',
      [
        'exec',
        containerName,
        'sh',
        '-c',
        'du -sk "$1" 2>/dev/null | cut -f1; echo "__AEGIS_SPLIT__"; find "$1" -type f 2>/dev/null',
        'sh',
        containerPath,
      ],
      { shell: false, timeout: 6000, maxBuffer: 32 * 1024 * 1024 }
    );
    const [kbPart, filesPart = ''] = stdout.split('__AEGIS_SPLIT__');
    const totalKb = Number.parseInt(String(kbPart || '').trim(), 10);
    const totalBytes = Number.isFinite(totalKb) && totalKb >= 0 ? totalKb * 1024 : 0;
    const prefix = containerPath.endsWith('/') ? containerPath : `${containerPath}/`;
    const stats = { totalFiles: 0, pdfCount: 0, documentCount: 0, photoCount: 0, otherCount: 0, totalBytes, unreadableDirs: 0 };

    for (const rawLine of filesPart.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const rel = line.startsWith(prefix) ? line.slice(prefix.length) : path.basename(line);
      if (!shouldIncludeRelativePath(rel, 'all')) continue;
      stats.totalFiles += 1;
      const cat = classifyAssetFile(rel);
      if (cat === 'pdf') {
        stats.pdfCount += 1;
        stats.documentCount += 1;
      } else if (cat === 'document') {
        stats.documentCount += 1;
      } else if (cat === 'photo') {
        stats.photoCount += 1;
      } else {
        stats.otherCount += 1;
      }
    }
    return stats;
  } catch (err) {
    return {
      totalFiles: 0,
      pdfCount: 0,
      documentCount: 0,
      photoCount: 0,
      otherCount: 0,
      totalBytes: 0,
      probeError: String(err.message || 'Gagal memindai kontainer').slice(0, 200),
    };
  }
}

function makeFolderName(raw) {
  return String(raw || 'website')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'website';
}

export async function discoverAssetSources(db, config, { forceRefresh = false } = {}) {
  const websites = db ? await db.prepare('SELECT id, name, domain, url, container_name FROM websites ORDER BY id ASC').all() : [];
  const siteByContainer = new Map();
  for (const w of websites) {
    if (w.container_name) {
      siteByContainer.set(w.container_name, w);
    }
  }

  const sources = [];
  const seenVolumeKeys = new Set();
  const seenAppFolders = new Set();

  if (Array.isArray(config.customAssetSources)) {
    for (const custom of config.customAssetSources) {
      if (!custom?.path || !fs.existsSync(custom.path)) continue;
      const id = makeFolderName(custom.id || custom.label || path.basename(custom.path));
      const stats = walkLocalDirectoryStats(custom.path);
      sources.push({
        id,
        label: custom.label || id,
        domain: custom.domain || '',
        containerName: custom.containerName || '',
        containerStatus: 'local',
        kind: 'local_dir',
        localPath: custom.path,
        sourcePathDisplay: custom.path,
        volumeName: '',
        folderName: id,
        largeDataset: stats.totalBytes >= LARGE_DATASET_BYTES,
        stats,
      });
    }
  }

  const socketPath = config.dockerSocketPath || '/var/run/docker.sock';
  if (!config.disableDockerAssetDiscovery && fs.existsSync(socketPath)) {
    try {
      const containerList = await dockerSocketRequest(socketPath, 'GET', '/containers/json?all=1');
      const inspected = [];
      for (const item of containerList || []) {
        const name = String((item.Names?.[0] || '').replace(/^\//, ''));
        if (!name || INFRA_CONTAINERS_RE.test(name)) continue;
        try {
          const info = await dockerSocketRequest(socketPath, 'GET', `/containers/${item.Id}/json`);
          inspected.push({ info, name, running: info.State?.Running === true, linkedSite: siteByContainer.get(name) || null });
        } catch {
          // skip unreadable container
        }
      }

      // Prioritize containers linked to registered websites, then running containers
      inspected.sort((a, b) => Number(Boolean(b.linkedSite)) - Number(Boolean(a.linkedSite)) || Number(b.running) - Number(a.running));

      for (const entry of inspected) {
        const mounts = entry.info.Mounts || [];
        // Sort most-specific destination paths first (e.g. /app/media before /app)
        const sortedMounts = [...mounts].sort((a, b) => String(b.Destination || '').length - String(a.Destination || '').length);

        for (const m of sortedMounts) {
          const dest = String(m.Destination || '');
          const src = String(m.Source || '');
          const volName = String(m.Name || '');
          if (!dest || dest === '/var/run/docker.sock' || dest === '/srv/backups' || dest === '/srv/docker/apps') continue;
          if (/staticfiles|\/static\b|\.conf$|\.sh$|\.txt$/i.test(dest)) continue;
          const isNextcloudRoot = entry.name === 'nextcloud-app' && dest === '/var/www/html';
          const matchesAssetDest = isNextcloudRoot || ASSET_DEST_RE.test(dest) || /(?:media|upload|storage)/i.test(volName);
          if (!matchesAssetDest) continue;

          // For Nextcloud, back up /var/www/html/data (user files) rather than core PHP application files
          const targetDest = isNextcloudRoot ? '/var/www/html/data' : dest;
          const volumeKey = volName || (isNextcloudRoot ? `${src}/data` : src);
          if (!volumeKey || seenVolumeKeys.has(volumeKey)) continue;
          seenVolumeKeys.add(volumeKey);

          const appMatch = src.match(/\/srv\/docker\/apps\/([^/]+)/);
          if (appMatch) seenAppFolders.add(appMatch[1]);
          const composeWorkDir = String(entry.info.Config?.Labels?.['com.docker.compose.project.working_dir'] || '');
          const composeAppMatch = composeWorkDir.match(/\/srv\/docker\/apps\/([^/]+)/);
          if (composeAppMatch) seenAppFolders.add(composeAppMatch[1]);

          const localMapped = mapHostSourceToLocalAppsRoot(
            isNextcloudRoot ? `${src}/data` : src,
            config
          );
          const isReadableLocal = Boolean(localMapped && fs.existsSync(localMapped) && fs.statSync(localMapped).isDirectory());
          const sourceId = makeFolderName(`${entry.name}-${path.basename(targetDest)}`);
          const cacheKey = `${sourceId}:${volumeKey}`;
          const cached = !forceRefresh ? statsCache.get(cacheKey) : null;

          let stats;
          if (cached && Date.now() - cached.ts < STATS_CACHE_TTL_MS) {
            stats = cached.stats;
          } else if (isReadableLocal) {
            stats = walkLocalDirectoryStats(localMapped);
            statsCache.set(cacheKey, { ts: Date.now(), stats });
          } else if (entry.running) {
            stats = await probeDockerContainerStats(entry.name, targetDest);
            statsCache.set(cacheKey, { ts: Date.now(), stats });
          } else {
            stats = { totalFiles: 0, pdfCount: 0, documentCount: 0, photoCount: 0, otherCount: 0, totalBytes: 0, probeError: 'Container tidak berjalan' };
          }

          sources.push({
            id: sourceId,
            label: entry.linkedSite?.name || entry.name,
            domain: entry.linkedSite?.domain || '',
            containerName: entry.name,
            containerPath: targetDest,
            containerStatus: entry.running ? 'running' : 'stopped',
            kind: isReadableLocal ? 'local_dir' : 'docker_archive',
            localPath: isReadableLocal ? localMapped : '',
            sourcePathDisplay: `${entry.name}:${targetDest}`,
            volumeName: volName,
            folderName: makeFolderName(entry.linkedSite?.domain || entry.name),
            largeDataset: stats.totalBytes >= LARGE_DATASET_BYTES,
            stats,
          });
        }
      }
    } catch {
      // Fallback to local scan below
    }
  }

  // Fallback local directory discovery under appsScanRoot for apps without Docker container mounts
  if (config.appsScanRoot && fs.existsSync(config.appsScanRoot)) {
    try {
      for (const dir of fs.readdirSync(config.appsScanRoot, { withFileTypes: true })) {
        if (!dir.isDirectory() || seenAppFolders.has(dir.name)) continue;
        const appPath = path.join(config.appsScanRoot, dir.name);
        for (const sub of ['media', 'storage', 'uploads', 'public/uploads']) {
          const candidate = path.join(appPath, sub);
          if (!fs.existsSync(candidate) || !fs.statSync(candidate).isDirectory()) continue;
          if (seenVolumeKeys.has(candidate)) continue;
          const id = makeFolderName(`${dir.name}-${sub.replaceAll('/', '-')}`);
          if (sources.some((s) => s.id === id)) continue;
          const stats = walkLocalDirectoryStats(candidate);
          if (stats.totalFiles === 0) continue;
          seenVolumeKeys.add(candidate);
          sources.push({
            id,
            label: dir.name,
            domain: '',
            containerName: '',
            containerPath: '',
            containerStatus: 'local',
            kind: 'local_dir',
            localPath: candidate,
            sourcePathDisplay: candidate,
            volumeName: '',
            folderName: makeFolderName(dir.name),
            largeDataset: stats.totalBytes >= LARGE_DATASET_BYTES,
            stats,
          });
        }
      }
    } catch {
      // Ignore unreadable appsScanRoot
    }
  }

  return sources;
}

function collectLocalFiles(rootDir, assetFilter) {
  const realRoot = fs.realpathSync(rootDir);
  const files = [];
  function walk(dir, relPrefix) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIR_NAMES.has(entry.name)) continue;
        walk(full, rel);
        continue;
      }
      if (!entry.isFile()) continue;
      if (!shouldIncludeRelativePath(rel, assetFilter)) continue;
      try {
        const st = fs.statSync(full);
        files.push({ relPath: rel, fullPath: full, size: st.size, mtime: st.mtime });
      } catch {
        // skip vanished file
      }
    }
  }
  walk(realRoot, '');
  return files;
}

async function computeFileSha256(filePath) {
  const hash = crypto.createHash('sha256');
  const stream = fs.createReadStream(filePath);
  for await (const chunk of stream) {
    hash.update(chunk);
  }
  return hash.digest('hex');
}

function stripArchiveBasePrefix(rawTarName, containerPath) {
  const clean = String(rawTarName || '').replace(/^\.\//, '').replace(/^\/+/, '');
  const baseSegment = path.posix.basename(String(containerPath || '').replace(/\/+$/, ''));
  if (baseSegment && clean.startsWith(`${baseSegment}/`)) {
    return clean.slice(baseSegment.length + 1);
  }
  return clean;
}

async function appendSourceToZip({ source, zip, assetFilter, prefixFolder, config, onFileProcessed }) {
  const summary = {
    id: source.id,
    label: source.label,
    domain: source.domain,
    sourcePath: source.sourcePathDisplay,
    fileCount: 0,
    bytesAdded: 0,
  };

  if (source.kind === 'local_dir' && source.localPath) {
    const files = collectLocalFiles(source.localPath, assetFilter);
    for (const f of files) {
      const entryName = prefixFolder ? `${prefixFolder}/${f.relPath}` : f.relPath;
      const stream = fs.createReadStream(f.fullPath);
      await zip.addStream({ name: entryName, stream, mtime: f.mtime, expectedSize: f.size });
      summary.fileCount += 1;
      summary.bytesAdded += f.size;
      onFileProcessed(f.size);
    }
    return summary;
  }

  if (source.kind === 'docker_archive' && source.containerName && source.containerPath) {
    const socketPath = config.dockerSocketPath || '/var/run/docker.sock';
    const tarStream = await dockerArchiveStream(socketPath, source.containerName, source.containerPath);
    await parseTarStream(tarStream, async (header, fileStream) => {
      const rel = stripArchiveBasePrefix(header.name, source.containerPath);
      if (!shouldIncludeRelativePath(rel, assetFilter)) {
        fileStream.resume();
        return;
      }
      const entryName = prefixFolder ? `${prefixFolder}/${rel}` : rel;
      await zip.addStream({
        name: entryName,
        stream: fileStream,
        mtime: header.mtime,
        expectedSize: header.size,
      });
      summary.fileCount += 1;
      summary.bytesAdded += header.size;
      onFileProcessed(header.size);
    });
    return summary;
  }

  throw new Error(`Tipe sumber aset tidak didukung: ${source.id}`);
}

function checkAvailableDiskSpace(targetDir, estimatedBytes) {
  try {
    const st = fs.statfsSync(targetDir);
    const freeBytes = Number(st.bavail) * Number(st.bsize);
    const requiredMin = Math.max(256 * 1024 * 1024, Math.floor(estimatedBytes * 1.15) + 128 * 1024 * 1024);
    if (freeBytes < requiredMin) {
      return {
        ok: false,
        freeBytes,
        requiredMin,
        reason: `Ruang disk tersisa di ${targetDir} tidak mencukupi (tersedia ${(freeBytes / 1024 / 1024).toFixed(0)} MB, perkiraan butuh ${(requiredMin / 1024 / 1024).toFixed(0)} MB)`,
      };
    }
    return { ok: true, freeBytes };
  } catch {
    return { ok: true, freeBytes: null };
  }
}

export function getDiskStats(config) {
  const dir = getAssetsBackupDir(config);
  try {
    const st = fs.statfsSync(dir);
    const totalBytes = Number(st.blocks) * Number(st.bsize);
    const freeBytes = Number(st.bavail) * Number(st.bsize);
    const usedBytes = Math.max(0, totalBytes - Number(st.bfree) * Number(st.bsize));
    return { path: dir, totalBytes, freeBytes, usedBytes };
  } catch {
    return { path: dir, totalBytes: 0, freeBytes: 0, usedBytes: 0 };
  }
}

export function getAssetBackupJob(jobId) {
  return activeJobs.get(jobId) || null;
}

export function listActiveAssetBackupJobs() {
  return [...activeJobs.values()].slice(-20);
}

async function buildSingleZipArchive({
  db,
  config,
  selectedSources,
  assetFilter,
  scope,
  actorUsername,
  archiveStem,
  overwriteLatest = false,
  onProgress,
}) {
  const assetsDir = getAssetsBackupDir(config);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const safeStem = makeFolderName(archiveStem || 'website-assets');
  const filterSuffix = assetFilter === 'all' ? 'all' : assetFilter;
  const archiveName = overwriteLatest
    ? `${safeStem}-${filterSuffix}-latest.zip`
    : `${safeStem}-${filterSuffix}-${stamp}.zip`;
  const finalPath = path.join(assetsDir, archiveName);
  const tempPath = `${finalPath}.tmp-${crypto.randomBytes(4).toString('hex')}`;

  const zip = createStreamingZipWriter(tempPath);
  const manifestSources = [];
  let totalFiles = 0;

  try {
    const multiSource = selectedSources.length > 1;
    for (const src of selectedSources) {
      onProgress?.({ currentSource: src.label });
      const prefix = multiSource ? src.folderName : '';
      const srcSummary = await appendSourceToZip({
        source: src,
        zip,
        assetFilter,
        prefixFolder: prefix,
        config,
        onFileProcessed: (bytes) => onProgress?.({ addedFiles: 1, addedBytes: bytes }),
      });
      manifestSources.push(srcSummary);
      totalFiles += srcSummary.fileCount;
    }

    const manifest = {
      generatedAt: new Date().toISOString(),
      createdBy: actorUsername,
      scope,
      assetFilter,
      overwriteLatest,
      totalFiles,
      sources: manifestSources,
    };
    await zip.addBuffer({
      name: 'MANIFEST.json',
      buffer: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8'),
      compress: true,
    });

    await zip.finalize();
    const stat = fs.statSync(tempPath);
    const sha256 = await computeFileSha256(tempPath);
    const cdCheck = await readZipCentralDirectory(tempPath, 10);
    const status = cdCheck.valid ? 'verified' : 'corrupted';
    const now = new Date().toISOString();
    const verifiedAt = cdCheck.valid ? now : null;

    // Atomic POSIX replace keeps the prior archive untouched if building or hashing fails
    fs.renameSync(tempPath, finalPath);
    fs.chmodSync(finalPath, 0o600);

    const rowRes = await db.prepare(`
      INSERT INTO asset_backups (
        archive_name, scope, asset_filter, sources_json, file_path,
        file_count, size_bytes, sha256_hash, status, error_text, verified_at, created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)
      ON CONFLICT (file_path) DO UPDATE SET
        archive_name = excluded.archive_name,
        scope = excluded.scope,
        asset_filter = excluded.asset_filter,
        sources_json = excluded.sources_json,
        file_count = excluded.file_count,
        size_bytes = excluded.size_bytes,
        sha256_hash = excluded.sha256_hash,
        status = excluded.status,
        error_text = '',
        verified_at = excluded.verified_at,
        created_by = excluded.created_by,
        created_at = excluded.created_at
    `).run(
      archiveName,
      scope,
      assetFilter,
      JSON.stringify(manifestSources),
      finalPath,
      totalFiles,
      stat.size,
      sha256,
      status,
      verifiedAt,
      actorUsername,
      now
    );

    return {
      id: Number(rowRes.lastInsertRowid),
      archiveName,
      filePath: finalPath,
      fileCount: totalFiles,
      sizeBytes: stat.size,
      sha256,
      status,
      sources: manifestSources,
      createdAt: now,
    };
  } catch (err) {
    await zip.abort();
    throw err;
  }
}

async function cleanupPreviousArchivesExcept(db, config, keepIds, { createdByOnly = null } = {}) {
  const keepSet = new Set(keepIds.map((id) => Number(id)));
  const rows = createdByOnly
    ? await db.prepare('SELECT * FROM asset_backups WHERE created_by = ? ORDER BY id DESC').all(createdByOnly)
    : await db.prepare('SELECT * FROM asset_backups ORDER BY id DESC').all();
  let removed = 0;
  for (const row of rows) {
    if (keepSet.has(Number(row.id))) continue;
    try {
      await deleteAssetBackup(db, config, row.id);
      removed += 1;
    } catch {
      // ignore missing/locked file
    }
  }
  return removed;
}

export async function startAssetBackupJob({
  db,
  config,
  sourceIds,
  assetFilter = 'all',
  bundleMode = 'combined',
  overwriteLatest = false,
  actorUsername = 'admin',
  actorUserId = null,
  actorRole = 'admin',
  ipAddress = '127.0.0.1',
}) {
  if (!['all', 'documents', 'photos'].includes(assetFilter)) {
    throw new Error('Filter jenis aset harus all, documents, atau photos');
  }
  if (!['combined', 'separate'].includes(bundleMode)) {
    throw new Error('Mode paket ZIP harus combined atau separate');
  }

  const allSources = await discoverAssetSources(db, config);
  const requestedSet = new Set(Array.isArray(sourceIds) ? sourceIds.map((x) => String(x)) : []);
  const selectedSources = requestedSet.size > 0
    ? allSources.filter((s) => requestedSet.has(s.id))
    : allSources.filter((s) => !s.largeDataset);

  if (selectedSources.length === 0) {
    throw new Error('Pilih minimal satu sumber aset website yang valid untuk dibackup');
  }

  const estimatedBytes = selectedSources.reduce((sum, s) => {
    const totalBytes = Number(s.stats?.totalBytes || 0);
    const totalFiles = Number(s.stats?.totalFiles || 0);
    if (assetFilter === 'all' || totalFiles <= 0) return sum + totalBytes;
    const matchCount = assetFilter === 'documents' ? Number(s.stats?.documentCount || 0) : Number(s.stats?.photoCount || 0);
    return sum + Math.round((totalBytes * matchCount) / totalFiles);
  }, 0);
  const estimatedFiles = selectedSources.reduce((sum, s) => {
    if (assetFilter === 'documents') return sum + Number(s.stats?.documentCount || 0);
    if (assetFilter === 'photos') return sum + Number(s.stats?.photoCount || 0);
    return sum + Number(s.stats?.totalFiles || 0);
  }, 0);
  const spaceCheck = checkAvailableDiskSpace(getAssetsBackupDir(config), estimatedBytes);
  if (!spaceCheck.ok) {
    throw new Error(spaceCheck.reason);
  }

  const jobId = `assetjob-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const job = {
    id: jobId,
    status: 'running',
    assetFilter,
    bundleMode,
    overwriteLatest: Boolean(overwriteLatest),
    totalEstimatedFiles: estimatedFiles,
    totalEstimatedBytes: estimatedBytes,
    processedFiles: 0,
    processedBytes: 0,
    currentSource: selectedSources[0]?.label || '',
    percent: 0,
    results: [],
    error: '',
    startedAt: new Date().toISOString(),
    finishedAt: null,
  };
  activeJobs.set(jobId, job);
  if (activeJobs.size > 40) {
    const oldestKey = activeJobs.keys().next().value;
    if (oldestKey) activeJobs.delete(oldestKey);
  }

  const runPromise = (async () => {
    try {
      const updateProgress = ({ currentSource, addedFiles = 0, addedBytes = 0 }) => {
        if (currentSource) job.currentSource = currentSource;
        job.processedFiles += addedFiles;
        job.processedBytes += addedBytes;
        if (job.totalEstimatedFiles > 0) {
          job.percent = Math.min(99, Math.round((job.processedFiles / job.totalEstimatedFiles) * 100));
        }
      };

      if (bundleMode === 'combined') {
        const stem = selectedSources.length === allSources.length
          ? 'semua-website-lengkap'
          : selectedSources.length === 1
            ? selectedSources[0].folderName
            : 'gabungan-website';
        const res = await buildSingleZipArchive({
          db,
          config,
          selectedSources,
          assetFilter,
          scope: selectedSources.length === allSources.length ? 'all' : selectedSources.length === 1 ? 'single' : 'selected',
          actorUsername,
          archiveStem: stem,
          overwriteLatest: Boolean(overwriteLatest),
          onProgress: updateProgress,
        });
        job.results.push(res);
      } else {
        for (const src of selectedSources) {
          const res = await buildSingleZipArchive({
            db,
            config,
            selectedSources: [src],
            assetFilter,
            scope: 'single',
            actorUsername,
            archiveStem: src.folderName,
            overwriteLatest: Boolean(overwriteLatest),
            onProgress: updateProgress,
          });
          job.results.push(res);
        }
      }

      if (overwriteLatest && job.results.length > 0) {
        await cleanupPreviousArchivesExcept(db, config, job.results.map((r) => r.id));
      }

      job.status = 'completed';
      job.percent = 100;
      job.finishedAt = new Date().toISOString();

      await appendAuditLog(db, {
        actorUserId,
        actorUsername,
        actorRole,
        ipAddress,
        action: 'asset_backups.create',
        targetType: 'asset_backup',
        targetId: job.results.map((r) => r.archiveName).join(','),
        details: {
          assetFilter,
          bundleMode,
          overwriteLatest: Boolean(overwriteLatest),
          archivesCount: job.results.length,
          totalBytes: job.results.reduce((s, r) => s + r.sizeBytes, 0),
          totalFiles: job.results.reduce((s, r) => s + r.fileCount, 0),
        },
      });
    } catch (err) {
      job.status = 'failed';
      job.error = String(err.message || 'Proses backup ZIP gagal');
      job.finishedAt = new Date().toISOString();
    }
  })();

  return { job, completionPromise: runPromise };
}

export async function discoverAssetBackups(db, config) {
  const assetsDir = getAssetsBackupDir(config);
  const root = fs.realpathSync(assetsDir);
  let entries = [];
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return [];
  }

  const found = [];
  for (const entry of entries) {
    if (!entry.isFile() || entry.isSymbolicLink() || !entry.name.toLowerCase().endsWith('.zip')) continue;
    const fullPath = path.resolve(root, entry.name);
    if (!fullPath.startsWith(`${root}${path.sep}`)) continue;
    const stat = fs.statSync(fullPath);
    const existing = await db.prepare('SELECT id, size_bytes FROM asset_backups WHERE file_path = ?').get(fullPath);
    if (existing) {
      if (Number(existing.size_bytes) !== stat.size) {
        await db.prepare('UPDATE asset_backups SET size_bytes = ? WHERE id = ?').run(stat.size, existing.id);
      }
      continue;
    }

    const cd = await readZipCentralDirectory(fullPath, 20).catch(() => ({ valid: false, entryCount: 0 }));
    const ins = await db.prepare(`
      INSERT INTO asset_backups (
        archive_name, scope, asset_filter, sources_json, file_path,
        file_count, size_bytes, sha256_hash, status, verified_at, created_by, created_at
      ) VALUES (?, 'discovered', 'all', '[]', ?, ?, ?, '', ?, NULL, 'discovery', ?)
    `).run(
      entry.name,
      fullPath,
      cd.entryCount || 0,
      stat.size,
      cd.valid ? 'discovered' : 'corrupted',
      stat.mtime.toISOString()
    );
    found.push(Number(ins.lastInsertRowid));
  }
  return found;
}

export function resolveAssetBackupFile(filePath, config) {
  const assetsRoot = fs.realpathSync(getAssetsBackupDir(config));
  const resolved = path.resolve(filePath);
  if (!resolved.startsWith(`${assetsRoot}${path.sep}`) || !fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    throw new Error('File backup ZIP harus berada di dalam direktori penyimpanan backup aset');
  }
  const actual = fs.realpathSync(resolved);
  if (!actual.startsWith(`${assetsRoot}${path.sep}`)) {
    throw new Error('Lokasi file backup ZIP tidak valid');
  }
  return actual;
}

export async function verifyAssetBackup(db, config, backupId) {
  const row = await db.prepare('SELECT * FROM asset_backups WHERE id = ?').get(backupId);
  if (!row) throw new Error('Data backup aset tidak ditemukan');
  if (!fs.existsSync(row.file_path)) {
    await db.prepare('UPDATE asset_backups SET status = ? WHERE id = ?').run('missing', row.id);
    return { valid: false, reason: 'File ZIP tidak ditemukan di disk', filePath: row.file_path };
  }

  const resolved = resolveAssetBackupFile(row.file_path, config);
  const actualSha = await computeFileSha256(resolved);
  const checksumRecorded = Boolean(row.sha256_hash);
  const checksumMatch = !checksumRecorded || actualSha === row.sha256_hash;

  const cd = await readZipCentralDirectory(resolved, 50);
  let unzipValid = cd.valid;
  let unzipDetail = '';
  if (cd.valid) {
    try {
      await execFileAsync('unzip', ['-tq', resolved], { shell: false, timeout: 120_000, maxBuffer: 2 * 1024 * 1024 });
      unzipValid = true;
    } catch (err) {
      if (err.code === 'ENOENT') {
        unzipValid = cd.valid;
        unzipDetail = 'Verifikasi struktur ZIP Node.js (binary unzip tidak terpasang)';
      } else {
        unzipValid = false;
        unzipDetail = String(err.stderr || err.message || 'CRC ZIP tidak valid').slice(0, 300);
      }
    }
  }

  const valid = checksumMatch && cd.valid && unzipValid;
  const now = new Date().toISOString();
  await db.prepare('UPDATE asset_backups SET status = ?, verified_at = ?, file_count = ? WHERE id = ?')
    .run(valid ? 'verified' : 'corrupted', now, cd.entryCount || row.file_count, row.id);
  if (valid && !checksumRecorded) {
    await db.prepare('UPDATE asset_backups SET sha256_hash = ? WHERE id = ?').run(actualSha, row.id);
  }

  return {
    valid,
    checksumMatch,
    checksumRecorded,
    zipStructureValid: cd.valid,
    unzipCrcValid: unzipValid,
    entryCount: cd.entryCount,
    detail: unzipDetail,
    actualSha256: actualSha,
    expectedSha256: row.sha256_hash,
    verifiedAt: now,
  };
}

export async function getAssetBackupContents(db, config, backupId, maxEntries = 500) {
  const row = await db.prepare('SELECT * FROM asset_backups WHERE id = ?').get(backupId);
  if (!row) throw new Error('Data backup aset tidak ditemukan');
  const resolved = resolveAssetBackupFile(row.file_path, config);
  const cd = await readZipCentralDirectory(resolved, maxEntries);
  if (!cd.valid) throw new Error(cd.reason || 'File ZIP rusak atau tidak dapat dibaca');
  const entries = cd.entries.map((e) => ({
    ...e,
    category: classifyAssetFile(e.name),
  }));
  return {
    id: row.id,
    archiveName: row.archive_name,
    entryCount: cd.entryCount,
    truncated: cd.truncated,
    entries,
  };
}

export async function copyOrMoveAssetBackup(db, config, backup, destinationName, move = false, { overwrite = false } = {}) {
  const source = resolveAssetBackupFile(backup.file_path, config);
  const name = String(destinationName || '').trim();
  const segments = name.split(/[\\/]/);
  if (!segments.length || segments.some((s) => !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,120}$/.test(s) || s === '.' || s === '..')) {
    throw new Error('Lokasi tujuan harus berupa nama folder/file relatif tanpa .. atau karakter khusus');
  }

  const assetsRoot = fs.realpathSync(getAssetsBackupDir(config));
  const backupRoot = config.backupRoot && fs.existsSync(config.backupRoot) ? fs.realpathSync(config.backupRoot) : assetsRoot;
  const candidateRoots = [assetsRoot];
  if (backupRoot !== assetsRoot) {
    try {
      fs.accessSync(backupRoot, fs.constants.W_OK);
      candidateRoots.push(backupRoot);
    } catch {
      // backupRoot not writable; keep storage operations confined to assetsRoot
    }
  }
  const baseRoot = candidateRoots[candidateRoots.length - 1];
  const destination = path.resolve(baseRoot, ...segments);
  if (!destination.startsWith(`${baseRoot}${path.sep}`)) {
    throw new Error('Lokasi tujuan tidak valid');
  }
  fs.mkdirSync(path.dirname(destination), { recursive: true, mode: 0o700 });
  if (!fs.realpathSync(path.dirname(destination)).startsWith(`${baseRoot}${path.sep}`)) {
    throw new Error('Folder tujuan tidak valid');
  }
  if (fs.existsSync(destination) && !overwrite) {
    throw new Error('File tujuan sudah ada; gunakan nama lain');
  }

  if (move) {
    try {
      fs.renameSync(source, destination);
    } catch (err) {
      if (err.code !== 'EXDEV') throw err;
      const tmpDest = `${destination}.tmp-${crypto.randomBytes(4).toString('hex')}`;
      fs.copyFileSync(source, tmpDest, fs.constants.COPYFILE_EXCL);
      fs.renameSync(tmpDest, destination);
      fs.unlinkSync(source);
    }
    if (destination.startsWith(`${assetsRoot}${path.sep}`)) {
      await db.prepare('UPDATE asset_backups SET file_path = ?, archive_name = ? WHERE id = ?')
        .run(destination, path.basename(destination), backup.id);
    } else {
      await db.prepare('DELETE FROM asset_backups WHERE id = ?').run(backup.id);
    }
    return { id: backup.id, filePath: destination, moved: true };
  }

  const tmpDest = `${destination}.tmp-${crypto.randomBytes(4).toString('hex')}`;
  fs.copyFileSync(source, tmpDest, fs.constants.COPYFILE_EXCL);
  fs.renameSync(tmpDest, destination);
  return { id: backup.id, filePath: destination, moved: false };
}

export async function deleteAssetBackup(db, config, backupId) {
  const row = await db.prepare('SELECT * FROM asset_backups WHERE id = ?').get(backupId);
  if (!row) throw new Error('Data backup aset tidak ditemukan');
  if (fs.existsSync(row.file_path)) {
    const resolved = resolveAssetBackupFile(row.file_path, config);
    fs.unlinkSync(resolved);
  }
  await db.prepare('DELETE FROM asset_backups WHERE id = ?').run(row.id);
  return { deleted: true, id: row.id, archiveName: row.archive_name };
}

export async function getAssetBackupSchedule(db) {
  const row = await db.prepare('SELECT value_json FROM app_settings WHERE key = ?').get('asset_backup_schedule');
  const parsed = parseSafeJson(row?.value_json, null);
  return {
    enabled: false,
    intervalHours: 24,
    assetFilter: 'all',
    bundleMode: 'combined',
    sourceIds: [],
    includeLarge: false,
    overwriteLatest: true,
    retentionCount: 1,
    mirrorSubdir: '',
    lastRunAt: null,
    ...(parsed || {}),
    overwriteLatest: parsed?.overwriteLatest !== undefined ? Boolean(parsed.overwriteLatest) : true,
  };
}

export async function saveAssetBackupSchedule(db, input) {
  const current = await getAssetBackupSchedule(db);
  const enabled = Boolean(input.enabled);
  const intervalHours = Math.min(168, Math.max(1, Number(input.intervalHours || 24)));
  const assetFilter = ['all', 'documents', 'photos'].includes(input.assetFilter) ? input.assetFilter : 'all';
  const bundleMode = ['combined', 'separate'].includes(input.bundleMode) ? input.bundleMode : (current.bundleMode || 'combined');
  const includeLarge = Boolean(input.includeLarge);
  const overwriteLatest = input.overwriteLatest !== undefined ? Boolean(input.overwriteLatest) : Boolean(current.overwriteLatest ?? true);
  const retentionCount = overwriteLatest ? 1 : Math.min(60, Math.max(1, Number(input.retentionCount || 7)));
  let sourceIds = Array.isArray(current.sourceIds) ? current.sourceIds : [];
  if (Array.isArray(input.sourceIds)) {
    sourceIds = [...new Set(input.sourceIds.map((id) => String(id).trim()).filter((id) => /^[a-z0-9._-]+$/i.test(id)))];
    if (enabled && sourceIds.length === 0) {
      throw new Error('Pilih minimal satu website untuk backup ZIP terjadwal');
    }
  }
  const rawMirror = String(input.mirrorSubdir || '').trim();
  if (rawMirror) {
    const segments = rawMirror.split(/[\\/]/).filter(Boolean);
    if (segments.some((s) => !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,60}$/.test(s) || s === '.' || s === '..')) {
      throw new Error('Subfolder mirror harus nama relatif sederhana tanpa .. atau karakter khusus');
    }
  }
  const updated = {
    ...current,
    enabled,
    intervalHours,
    assetFilter,
    bundleMode,
    sourceIds,
    includeLarge,
    overwriteLatest,
    retentionCount,
    mirrorSubdir: rawMirror,
  };
  await db.prepare(`
    INSERT INTO app_settings (key, value_json, updated_at) VALUES (?, ?, ?)
    ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
  `).run('asset_backup_schedule', JSON.stringify(updated), new Date().toISOString());
  return updated;
}

async function applyAssetBackupRetention(db, config, retentionCount) {
  const rows = await db.prepare(`
    SELECT * FROM asset_backups
    WHERE created_by = 'scheduler' AND status IN ('verified', 'created')
    ORDER BY created_at DESC
  `).all();
  if (rows.length <= retentionCount) return 0;
  let removed = 0;
  for (const oldRow of rows.slice(retentionCount)) {
    try {
      await deleteAssetBackup(db, config, oldRow.id);
      removed += 1;
    } catch {
      // ignore missing/locked file
    }
  }
  return removed;
}

export async function runScheduledAssetBackupIfDue(db, config) {
  if (scheduledBackupRunning) return { ran: false, reason: 'already_running' };
  const schedule = await getAssetBackupSchedule(db);
  if (!schedule?.enabled) return { ran: false, reason: 'disabled' };

  const intervalMs = Math.max(1, Number(schedule.intervalHours || 24)) * 3600 * 1000;
  const lastMs = schedule.lastRunAt ? Date.parse(schedule.lastRunAt) : 0;
  if (lastMs && Date.now() - lastMs < intervalMs) {
    return { ran: false, reason: 'not_due' };
  }

  scheduledBackupRunning = true;
  try {
    const allSources = await discoverAssetSources(db, config);
    const configuredIds = Array.isArray(schedule.sourceIds) ? schedule.sourceIds.filter(Boolean) : [];
    const chosen = configuredIds.length > 0
      ? allSources.filter((s) => configuredIds.includes(s.id))
      : allSources.filter((s) => schedule.includeLarge || !s.largeDataset);
    if (chosen.length === 0) return { ran: false, reason: 'no_sources' };

    const overwriteLatest = schedule.overwriteLatest !== false;
    const { job, completionPromise } = await startAssetBackupJob({
      db,
      config,
      sourceIds: chosen.map((s) => s.id),
      assetFilter: schedule.assetFilter || 'all',
      bundleMode: schedule.bundleMode || 'combined',
      overwriteLatest,
      actorUsername: 'scheduler',
      actorRole: 'admin',
      ipAddress: '127.0.0.1',
    });
    await completionPromise;

    if (job.status === 'completed' && job.results.length > 0) {
      if (schedule.mirrorSubdir) {
        for (const created of job.results) {
          const destRel = path.posix.join(schedule.mirrorSubdir.replaceAll('\\', '/'), sanitizeZipEntryName(created.archiveName));
          await copyOrMoveAssetBackup(db, config, { id: created.id, file_path: created.filePath }, destRel, false, { overwrite: overwriteLatest }).catch(() => {});
        }
      }
      if (!overwriteLatest) {
        await applyAssetBackupRetention(db, config, Number(schedule.retentionCount || 7));
      }
      const nextSchedule = { ...schedule, lastRunAt: new Date().toISOString() };
      await db.prepare('UPDATE app_settings SET value_json = ?, updated_at = ? WHERE key = ?')
        .run(JSON.stringify(nextSchedule), nextSchedule.lastRunAt, 'asset_backup_schedule');
    }
    return { ran: true, status: job.status, archive: job.results[0] || null, archives: job.results };
  } finally {
    scheduledBackupRunning = false;
  }
}
