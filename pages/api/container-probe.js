import { readdir, readFile, writeFile, stat } from 'fs/promises';
import { execSync } from 'child_process';
import { randomBytes } from 'crypto';

export default async function handler(req, res) {
  const ts = new Date().toISOString();
  const marker = `probe-${randomBytes(4).toString('hex')}-${Date.now()}`;
  const results = {};

  // 1. List /tmp contents BEFORE writing
  try {
    const tmpFiles = await readdir('/tmp');
    results.tmp_before = tmpFiles.filter(f => f.startsWith('probe-') || f.startsWith('marker-'));
    results.tmp_total = tmpFiles.length;
    results.tmp_all = tmpFiles.slice(0, 50);
  } catch (e) {
    results.tmp_error = e.message;
  }

  // 2. Write our marker
  try {
    await writeFile(`/tmp/marker-${marker}`, JSON.stringify({
      ts,
      pid: process.pid,
      env_keys: Object.keys(process.env).filter(k => k.startsWith('VERCEL') || k.startsWith('AWS') || k.startsWith('NOW')),
    }));
    results.marker_written = marker;
  } catch (e) {
    results.marker_error = e.message;
  }

  // 3. Read any EXISTING markers from other invocations
  try {
    const tmpFiles = await readdir('/tmp');
    const markers = tmpFiles.filter(f => f.startsWith('marker-'));
    results.existing_markers = [];
    for (const m of markers) {
      try {
        const content = await readFile(`/tmp/${m}`, 'utf8');
        results.existing_markers.push({ name: m, content: JSON.parse(content) });
      } catch {}
    }
  } catch {}

  // 4. Process info
  results.process = {
    pid: process.pid,
    ppid: process.ppid,
    uid: process.getuid(),
    gid: process.getgid(),
    cwd: process.cwd(),
    uptime: process.uptime(),
    memoryUsage: process.memoryUsage(),
  };

  // 5. Environment variable keys (not values)
  results.env_keys = Object.keys(process.env).sort();

  // 6. Check /dev/shm
  try {
    const shmFiles = await readdir('/dev/shm');
    results.dev_shm = shmFiles;
  } catch (e) {
    results.dev_shm_error = e.message;
  }

  // 7. Check /proc for other processes
  try {
    const procs = execSync('ls /proc/ 2>/dev/null | grep -E "^[0-9]+$" | head -20', { encoding: 'utf8' });
    results.proc_pids = procs.trim().split('\n');

    const procDetails = [];
    for (const pid of results.proc_pids.slice(0, 10)) {
      try {
        const cmdline = await readFile(`/proc/${pid}/cmdline`, 'utf8');
        const statusRaw = await readFile(`/proc/${pid}/status`, 'utf8');
        const uidLine = statusRaw.split('\n').find(l => l.startsWith('Uid:'));
        procDetails.push({ pid, cmdline: cmdline.replace(/\0/g, ' ').substring(0, 100), uid: uidLine });
      } catch {}
    }
    results.proc_details = procDetails;
  } catch (e) {
    results.proc_error = e.message;
  }

  // 8. Hostname and network info
  try {
    results.hostname = execSync('hostname', { encoding: 'utf8' }).trim();
    results.ip = execSync('hostname -I 2>/dev/null || echo "N/A"', { encoding: 'utf8' }).trim();
  } catch {}

  // 9. Filesystem mounts
  try {
    results.mounts = execSync('mount | head -20', { encoding: 'utf8' }).trim();
  } catch (e) {
    results.mounts_error = e.message;
  }

  res.status(200).json({ timestamp: ts, marker, results });
}
