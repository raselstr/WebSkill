import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { validateHost, validatePort, sanitizeLogText } from '../security/validators.js';

const execFileAsync = promisify(execFile);

const ALLOWED_REMOTE_BINARIES = new Set([
  'docker',
  'nginx',
  'ufw',
  'fail2ban-client',
  'ss',
  'df',
  'free',
  'uptime',
  'tail',
  'ls',
  'stat',
  'chmod',
  'pg_dump',
  'psql',
  'npm',
  'systemctl',
  'uname',
]);

export async function runLocalCommand(binary, args = [], options = {}) {
  if (!ALLOWED_REMOTE_BINARIES.has(binary)) {
    throw new Error(`Binary tidak ada di allowlist eksekusi aman: ${binary}`);
  }
  const timeout = options.timeoutMs ?? 12000;
  try {
    const { stdout, stderr } = await execFileAsync(binary, args, {
      shell: false,
      timeout,
      maxBuffer: options.maxBuffer ?? 2 * 1024 * 1024,
      cwd: options.cwd,
      env: options.env ? { ...process.env, ...options.env } : process.env,
    });
    return { ok: true, stdout: stdout || '', stderr: stderr || '' };
  } catch (err) {
    return {
      ok: false,
      stdout: err.stdout || '',
      stderr: sanitizeLogText(err.stderr || err.message || 'Command failed', 2000),
      code: err.code,
    };
  }
}

export async function runNodeCommand(node, binary, args = [], options = {}) {
  if (!node || node.mode === 'local') {
    return runLocalCommand(binary, args, options);
  }
  if (!ALLOWED_REMOTE_BINARIES.has(binary)) {
    throw new Error(`Binary SSH tidak ada di allowlist: ${binary}`);
  }
  if (!validateHost(node.host) || !validatePort(node.ssh_port || 22)) {
    throw new Error('Konfigurasi host/port SSH tidak valid');
  }
  const sshArgs = [
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=8',
    '-o', 'StrictHostKeyChecking=accept-new',
    '-p', String(node.ssh_port || 22),
  ];
  if (node.ssh_key_path) {
    sshArgs.push('-i', node.ssh_key_path);
  }
  const userPrefix = node.ssh_user ? `${node.ssh_user}@` : '';
  sshArgs.push(`${userPrefix}${node.host}`);
  // Quote arguments individually for remote POSIX shell after strict allowlist validation
  const remoteCmd = [binary, ...args.map(posixQuote)].join(' ');
  sshArgs.push(remoteCmd);

  try {
    const { stdout, stderr } = await execFileAsync('ssh', sshArgs, {
      shell: false,
      timeout: options.timeoutMs ?? 15000,
      maxBuffer: options.maxBuffer ?? 2 * 1024 * 1024,
    });
    return { ok: true, stdout: stdout || '', stderr: stderr || '' };
  } catch (err) {
    return {
      ok: false,
      stdout: err.stdout || '',
      stderr: sanitizeLogText(err.stderr || err.message || 'SSH command failed', 2000),
      code: err.code,
    };
  }
}

function posixQuote(arg) {
  const s = String(arg);
  if (/^[a-zA-Z0-9_./:=+-]+$/.test(s)) return s;
  return `'${s.replace(/'/g, `'\\''`)}'`;
}
