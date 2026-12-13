import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { upsertAlert } from '../services/threatAnalyzer.js';

const execFileAsync = promisify(execFile);

export async function scanApplications(appsRoot, db) {
  if (!appsRoot || !fs.existsSync(appsRoot)) {
    return { scanned: false, reason: `Direktori aplikasi tidak ditemukan: ${appsRoot}`, apps: [] };
  }

  let entries = [];
  try {
    entries = fs.readdirSync(appsRoot, { withFileTypes: true }).filter((d) => d.isDirectory());
  } catch (err) {
    return { scanned: false, reason: err.message, apps: [] };
  }

  const apps = [];

  for (const dir of entries) {
    const appPath = path.join(appsRoot, dir.name);
    const appInfo = {
      name: dir.name,
      path: appPath,
      stacks: [],
      envExposedMode: null,
      npmAudit: null,
      findings: [],
    };

    try {
      const files = fs.readdirSync(appPath);

      if (files.includes('docker-compose.yml') || files.includes('docker-compose.yaml')) {
        appInfo.stacks.push('docker-compose');
      }

      // Check .env permissions
      const envPath = path.join(appPath, '.env');
      if (fs.existsSync(envPath)) {
        const st = fs.statSync(envPath);
        const modeOctal = (st.mode & 0o777).toString(8).padStart(3, '0');
        appInfo.envExposedMode = modeOctal;
        if ((st.mode & 0o004) !== 0) {
          appInfo.findings.push({
            severity: 'medium',
            category: 'app_security',
            code: 'env_world_readable',
            title: `File .env pada ${dir.name} terbaca oleh user lain (chmod ${modeOctal})`,
            summary: `File ${envPath} memiliki izin akses ${modeOctal}. Kredensial di dalamnya sebaiknya dibatasi hanya untuk pemilik (0600).`,
            manualSteps: [`Ubah permission file: chmod 600 ${envPath}`],
            autoAction: { type: 'FIX_ENV_PERMISSIONS', label: `Kunci Izin .env (${dir.name}) ke 0600`, target: envPath, risk: 'low' },
          });
        }
      }

      // Node.js / npm audit
      const pkgPath = path.join(appPath, 'package.json');
      if (fs.existsSync(pkgPath)) {
        appInfo.stacks.push('nodejs/npm');
        try {
          const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
          appInfo.packageName = pkg.name || dir.name;
          appInfo.dependenciesCount = Object.keys(pkg.dependencies || {}).length;
        } catch {
          // ignore invalid json
        }

        if (fs.existsSync(path.join(appPath, 'package-lock.json'))) {
          try {
            const { stdout } = await execFileAsync('npm', ['audit', '--json', '--offline'], {
              cwd: appPath,
              timeout: 7000,
              shell: false,
            });
            const audit = JSON.parse(stdout || '{}');
            const vulns = audit.metadata?.vulnerabilities || {};
            appInfo.npmAudit = vulns;
            if ((vulns.critical || 0) > 0 || (vulns.high || 0) > 0) {
              appInfo.findings.push({
                severity: vulns.critical > 0 ? 'high' : 'medium',
                category: 'app_security',
                code: 'npm_vulns',
                title: `Kerentanan Paket npm pada ${dir.name} (${vulns.critical || 0} critical, ${vulns.high || 0} high)`,
                summary: `Ditemukan dependency Node.js/npm rentan pada proyek ${dir.name}.`,
                manualSteps: [
                  `Masuk ke folder ${appPath} dan jalankan: npm audit`,
                  'Perbarui paket rentan: npm audit fix (atau tinjau breaking changes dengan npm audit fix --dry-run).',
                ],
              });
            }
          } catch (auditErr) {
            // npm audit exits non-zero when vulnerabilities are found! Parse stdout if JSON
            if (auditErr.stdout) {
              try {
                const audit = JSON.parse(auditErr.stdout);
                const vulns = audit.metadata?.vulnerabilities || {};
                appInfo.npmAudit = vulns;
                if ((vulns.critical || 0) > 0 || (vulns.high || 0) > 0) {
                  appInfo.findings.push({
                    severity: vulns.critical > 0 ? 'high' : 'medium',
                    category: 'app_security',
                    code: 'npm_vulns',
                    title: `Kerentanan Paket npm pada ${dir.name} (${vulns.critical || 0} critical, ${vulns.high || 0} high)`,
                    summary: `Ditemukan dependency Node.js/npm rentan pada proyek ${dir.name}.`,
                    manualSteps: [`Jalankan npm audit di ${appPath} untuk daftar CVE dan paket terdampak.`],
                  });
                }
              } catch {
                // offline cache missing or audit unsupported
              }
            }
          }
        }
      }

      // Python / Django posture check
      if (files.includes('manage.py') || files.includes('requirements.txt')) {
        appInfo.stacks.push('python/django');
        const settingsCandidates = findSettingsPy(appPath);
        for (const sp of settingsCandidates) {
          const content = fs.readFileSync(sp, 'utf8');
          if (/^\s*DEBUG\s*=\s*True\b/m.test(content)) {
            appInfo.findings.push({
              severity: 'high',
              category: 'app_security',
              code: 'django_debug_true',
              title: `Django DEBUG = True aktif pada ${dir.name}`,
              summary: `File ${sp} masih menetapkan DEBUG = True secara hardcoded. Di produksi ini membocorkan stack trace & environment variables!`,
              manualSteps: [
                `Ubah di ${sp} menjadi: DEBUG = os.environ.get("DEBUG", "False") == "True"`,
                'Pastikan ALLOWED_HOSTS berisi domain spesifik saja.',
              ],
            });
          }
          if (/ALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]\s*\]/.test(content)) {
            appInfo.findings.push({
              severity: 'medium',
              category: 'app_security',
              code: 'django_wildcard_hosts',
              title: `Django ALLOWED_HOSTS = ['*'] pada ${dir.name}`,
              summary: `Wildcard host header rentan terhadap Host Header Injection dan cache poisoning.`,
              manualSteps: [`Batasi ALLOWED_HOSTS di ${sp} hanya ke domain resmi website Anda.`],
            });
          }
        }
      }
    } catch {
      // Unreadable directory in sandbox
      appInfo.unreadable = true;
    }

    if (db) {
      for (const f of appInfo.findings) {
        await upsertAlert(db, {
          dedupeKey: `app:${dir.name}:${f.code}`,
          source: 'app',
          assetType: 'application',
          assetName: dir.name,
          severity: f.severity,
          category: f.category,
          title: f.title,
          summary: f.summary,
          technicalEvidence: { appPath, stacks: appInfo.stacks, npmAudit: appInfo.npmAudit },
          impactDescription: f.summary,
          manualSteps: f.manualSteps,
          autoActions: f.autoAction ? [f.autoAction] : [],
        });
      }
      if (!appInfo.unreadable && !appInfo.findings.some((f) => f.code === 'env_world_readable')) {
        await db.prepare(`
          UPDATE alerts SET status = 'resolved', resolved_at = ?, resolved_by = 'application_posture_monitor'
          WHERE dedupe_key = ? AND status IN ('open', 'acknowledged', 'mitigated')
        `).run(new Date().toISOString(), `app:${dir.name}:env_world_readable`);
      }
    }

    apps.push(appInfo);
  }

  return { scanned: true, apps };
}

function findSettingsPy(appPath) {
  const hits = [];
  try {
    for (const entry of fs.readdirSync(appPath, { withFileTypes: true })) {
      if (entry.isDirectory() && !entry.name.startsWith('.') && entry.name !== 'node_modules' && entry.name !== 'venv') {
        const candidate = path.join(appPath, entry.name, 'settings.py');
        if (fs.existsSync(candidate)) hits.push(candidate);
      }
    }
  } catch {
    // ignore
  }
  return hits;
}
