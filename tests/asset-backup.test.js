import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { Readable } from 'node:stream';
import { createStreamingZipWriter, readZipCentralDirectory } from '../src/services/zipBuilder.js';
import { parseTarStream } from '../src/services/tarReader.js';
import { shouldIncludeRelativePath, classifyAssetFile, runScheduledAssetBackupIfDue } from '../src/services/assetBackupService.js';
import { createAppServer } from '../src/server.js';
import { createTestConfig, hasTestDatabase } from './testDb.js';

function buildTarRecord(name, contentBuffer, typeflag = '0') {
  const header = Buffer.alloc(512, 0);
  const nameBuf = Buffer.from(name, 'utf8');
  if (nameBuf.length <= 100) {
    nameBuf.copy(header, 0);
  } else {
    throw new Error('Use PAX record for names > 100 bytes in helper');
  }
  header.write('0000644\0', 100, 'ascii');
  header.write('0000000\0', 108, 'ascii');
  header.write('0000000\0', 116, 'ascii');
  header.write(contentBuffer.length.toString(8).padStart(11, '0') + '\0', 124, 'ascii');
  header.write('14500000000\0', 136, 'ascii');
  header.write('        ', 148, 'ascii');
  header.write(typeflag, 156, 'ascii');
  header.write('ustar\0', 257, 'ascii');
  header.write('00', 263, 'ascii');
  let sum = 0;
  for (let i = 0; i < 512; i += 1) sum += header[i];
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');
  const padLen = (512 - (contentBuffer.length % 512)) % 512;
  return Buffer.concat([header, contentBuffer, Buffer.alloc(padLen, 0)]);
}

function buildPaxTarEntry(longPath, contentBuffer) {
  const bodyCore = `path=${longPath}\n`;
  let totalLen = bodyCore.length + 3;
  while (true) {
    const line = `${totalLen} ${bodyCore}`;
    if (Buffer.byteLength(line, 'utf8') === totalLen) {
      const paxBuf = Buffer.from(line, 'utf8');
      return Buffer.concat([
        buildTarRecord('PaxHeader/long', paxBuf, 'x'),
        buildTarRecord(longPath.slice(0, 95), contentBuffer, '0'),
      ]);
    }
    totalLen = Buffer.byteLength(`${totalLen} ${bodyCore}`, 'utf8');
  }
}

test('shouldIncludeRelativePath blocks secrets/caches and filters PDFs vs photos', () => {
  assert.equal(shouldIncludeRelativePath('.env', 'all'), false);
  assert.equal(shouldIncludeRelativePath('sub/.env.prod', 'all'), false);
  assert.equal(shouldIncludeRelativePath('.aegis_master.key', 'all'), false);
  assert.equal(shouldIncludeRelativePath('certs/server.pem', 'all'), false);
  assert.equal(shouldIncludeRelativePath('webjs/default/GrShaderCache/foo.bin', 'all'), false);
  assert.equal(shouldIncludeRelativePath('spj/laporan/bukti.pdf', 'all'), true);

  assert.equal(shouldIncludeRelativePath('spj/laporan/bukti.pdf', 'documents'), true);
  assert.equal(shouldIncludeRelativePath('spj/laporan/foto.jpg', 'documents'), false);

  assert.equal(shouldIncludeRelativePath('spj/laporan/foto.jpg', 'photos'), true);
  assert.equal(shouldIncludeRelativePath('spj/laporan/bukti.pdf', 'photos'), false);
  assert.equal(classifyAssetFile('dokumen.PDF'), 'pdf');
  assert.equal(classifyAssetFile('gambar.webp'), 'photo');
});

test('parseTarStream + createStreamingZipWriter roundtrips short and >120-char PAX filenames cleanly', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-zip-'));
  try {
    const pdfData = Buffer.from('%PDF-1.4\nDummy SPJ PDF Payload 123456\n%%EOF');
    const jpgData = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
    const longPath = 'media/sources/2026/12/2026pmkeuangan002_Indikator_Tingkat_Kinerja_Daerah_dan_Petunjuk_Teknis_Laporan_Realisasi_Akhir_Tahun.pdf';
    assert.ok(longPath.length > 100);

    const tarBuf = Buffer.concat([
      buildTarRecord('media/foto_kegiatan.jpg', jpgData),
      buildPaxTarEntry(longPath, pdfData),
      Buffer.alloc(1024, 0),
    ]);

    const zipPath = path.join(tmpDir, 'test-archive.zip');
    const writer = createStreamingZipWriter(zipPath);

    await parseTarStream(Readable.from([tarBuf.subarray(0, 300), tarBuf.subarray(300, 900), tarBuf.subarray(900)]), async (hdr, stream) => {
      await writer.addStream({ name: hdr.name, stream, mtime: hdr.mtime, expectedSize: hdr.size });
    });
    await writer.finalize();

    const cd = await readZipCentralDirectory(zipPath);
    assert.equal(cd.valid, true);
    assert.equal(cd.entryCount, 2);
    assert.equal(cd.entries[0].name, 'media/foto_kegiatan.jpg');
    assert.equal(cd.entries[1].name, longPath);

    // Validate with unzip CLI if installed in container/host
    try {
      execFileSync('unzip', ['-tq', zipPath]);
      const extractedPdf = execFileSync('unzip', ['-p', zipPath, longPath]);
      assert.deepEqual(extractedPdf, pdfData);
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Asset backup API E2E: discover, create combined/filtered ZIP, contents, download, verify, copy/move, schedule, delete', { skip: !hasTestDatabase }, async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-asset-e2e-'));
  const site1Dir = path.join(tmpDir, 'site1_media');
  const site2Dir = path.join(tmpDir, 'site2_storage');
  const backupRoot = path.join(tmpDir, 'backups');

  fs.mkdirSync(path.join(site1Dir, 'spj'), { recursive: true });
  fs.mkdirSync(path.join(site2Dir, 'slide_media'), { recursive: true });
  fs.writeFileSync(path.join(site1Dir, 'spj', 'laporan_2026.pdf'), '%PDF-1.4\nLaporan Keuangan Daerah\n%%EOF');
  fs.writeFileSync(path.join(site1Dir, '.env'), 'SECRET=should_not_leak');
  fs.writeFileSync(path.join(site2Dir, 'slide_media', 'kegiatan.jpg'), Buffer.from([0xff, 0xd8, 0xff, 0xd9]));

  const testConfig = createTestConfig({
    dbPath: path.join(tmpDir, 'legacy.sqlite'),
    backupRoot,
    appsScanRoot: path.join(tmpDir, 'apps'),
    adminBootstrapUsername: '',
    adminBootstrapPassword: '',
    disableBackgroundLoop: true,
    disableDockerAssetDiscovery: true,
    customAssetSources: [
      { id: 'perjadin-media', label: 'Perjadin', domain: 'perjadin.test', path: site1Dir },
      { id: 'portal-storage', label: 'Portal BKAD', domain: 'portal.test', path: site2Dir },
    ],
  });

  const app = createAppServer({ ...testConfig, port: 0, host: '127.0.0.1' });
  await app.start();
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;

  try {
    const adminPassword = 'StrongAdminPassword99';
    const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', displayName: 'Admin', password: adminPassword }),
    });
    assert.equal(setupRes.status, 201);
    const cookie = setupRes.headers.get('set-cookie').split(';')[0];
    const { csrfToken } = await setupRes.json();

    // 1. Discover asset sources
    const srcRes = await (await fetch(`${baseUrl}/api/asset-sources`, { headers: { Cookie: cookie } })).json();
    assert.equal(srcRes.sources.length, 2);
    assert.equal(srcRes.sources[0].stats.pdfCount, 1);
    assert.equal(srcRes.sources[1].stats.photoCount, 1);

    // 2. Create combined ZIP backup (waiting synchronously for test determinism)
    const createRes = await fetch(`${baseUrl}/api/asset-backups`, {
      method: 'POST',
      headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ sourceIds: ['perjadin-media', 'portal-storage'], assetFilter: 'all', bundleMode: 'combined', wait: true }),
    });
    assert.equal(createRes.status, 201);
    const { job } = await createRes.json();
    assert.equal(job.status, 'completed');
    assert.equal(job.results.length, 1);
    const createdId = job.results[0].id;

    // 3. List backups & inspect ZIP contents (ensure .env was excluded!)
    const listRes = await (await fetch(`${baseUrl}/api/asset-backups`, { headers: { Cookie: cookie } })).json();
    assert.equal(listRes.backups.length, 1);
    assert.equal(listRes.backups[0].status, 'verified');

    const contentsRes = await (await fetch(`${baseUrl}/api/asset-backups/${createdId}/contents`, { headers: { Cookie: cookie } })).json();
    const names = contentsRes.entries.map((e) => e.name);
    assert.ok(names.some((n) => n.endsWith('spj/laporan_2026.pdf')));
    assert.ok(names.some((n) => n.endsWith('slide_media/kegiatan.jpg')));
    assert.ok(names.includes('MANIFEST.json'));
    assert.equal(names.some((n) => n.includes('.env')), false);

    // 4. Download ZIP stream & verify PK signature + length
    const dlRes = await fetch(`${baseUrl}/api/asset-backups/${createdId}/download`, { headers: { Cookie: cookie } });
    assert.equal(dlRes.status, 200);
    assert.equal(dlRes.headers.get('content-type'), 'application/zip');
    const dlBytes = Buffer.from(await dlRes.arrayBuffer());
    assert.equal(dlBytes.subarray(0, 2).toString('ascii'), 'PK');

    // 5. Verify endpoint
    const verRes = await (await fetch(`${baseUrl}/api/asset-backups/${createdId}/verify`, {
      method: 'POST',
      headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken },
    })).json();
    assert.equal(verRes.valid, true);
    assert.equal(verRes.checksumMatch, true);

    // 6. Copy to mirror subfolder (requires step-up password)
    const copyRes = await fetch(`${baseUrl}/api/asset-backups/${createdId}/storage`, {
      method: 'POST',
      headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ destinationName: 'mirror/salinan.zip', move: false, confirmPassword: adminPassword }),
    });
    assert.equal(copyRes.status, 200);
    assert.ok(fs.existsSync(path.join(backupRoot, 'mirror', 'salinan.zip')));

    // 7. Save schedule with explicit sourceIds + overwriteLatest and verify old archives are replaced
    const schedRes = await fetch(`${baseUrl}/api/asset-backups/schedule`, {
      method: 'PUT',
      headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enabled: true,
        intervalHours: 12,
        assetFilter: 'documents',
        bundleMode: 'combined',
        sourceIds: ['perjadin-media'],
        overwriteLatest: true,
        retentionCount: 1,
        confirmPassword: adminPassword,
      }),
    });
    assert.equal(schedRes.status, 200);
    const schedJson = await schedRes.json();
    assert.deepEqual(schedJson.schedule.sourceIds, ['perjadin-media']);
    assert.equal(schedJson.schedule.overwriteLatest, true);
    assert.equal(schedJson.schedule.retentionCount, 1);

    const schedRun = await runScheduledAssetBackupIfDue(app.db, app.config);
    assert.equal(schedRun.ran, true);
    assert.equal(schedRun.status, 'completed');
    assert.ok(schedRun.archive.archiveName.endsWith('-latest.zip'));

    // Older manual archive (#createdId) must have been overwritten/cleaned up, leaving only the latest archive!
    const afterOverwriteList = await (await fetch(`${baseUrl}/api/asset-backups`, { headers: { Cookie: cookie } })).json();
    assert.equal(afterOverwriteList.backups.length, 1);
    assert.equal(afterOverwriteList.backups[0].id, schedRun.archive.id);

    // Run a second overwrite backup (updating lastRunAt to old timestamp) to confirm in-place overwrite works cleanly
    await app.db.prepare('UPDATE app_settings SET value_json = ? WHERE key = ?')
      .run(JSON.stringify({ ...schedJson.schedule, lastRunAt: '2020-01-01T00:00:00.000Z' }), 'asset_backup_schedule');
    const schedRun2 = await runScheduledAssetBackupIfDue(app.db, app.config);
    assert.equal(schedRun2.ran, true);
    assert.equal(schedRun2.status, 'completed');
    const afterSecondRun = await (await fetch(`${baseUrl}/api/asset-backups`, { headers: { Cookie: cookie } })).json();
    assert.equal(afterSecondRun.backups.length, 1);
    assert.equal(afterSecondRun.backups[0].archive_name, schedRun.archive.archiveName);

    const schedContents = await (await fetch(`${baseUrl}/api/asset-backups/${schedRun2.archive.id}/contents`, { headers: { Cookie: cookie } })).json();
    const schedNames = schedContents.entries.map((e) => e.name);
    assert.ok(schedNames.some((n) => n.includes('laporan_2026.pdf')));
    assert.equal(schedNames.some((n) => n.includes('kegiatan.jpg')), false);

    // 8. Delete remaining latest archive (requires step-up)
    const delRes = await fetch(`${baseUrl}/api/asset-backups/${schedRun2.archive.id}`, {
      method: 'DELETE',
      headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmPassword: adminPassword }),
    });
    assert.equal(delRes.status, 200);

    // 9. Audit log chain remains valid
    const auditVerify = await (await fetch(`${baseUrl}/api/audit-logs/verify`, { headers: { Cookie: cookie } })).json();
    assert.equal(auditVerify.valid, true);
  } finally {
    await app.stop();
    await app.db.dropSchema();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
