const fs = require('fs');
const os = require('os');
const { execSync } = require('child_process');

export default async function handler(req, res) {
  const url = req.query.url;

  if (url) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      const r = await fetch(url, {
        signal: controller.signal,
        headers: { 'User-Agent': 'test' },
        redirect: 'follow',
      });
      clearTimeout(timeout);
      const body = await r.text();
      return res.json({
        target: url,
        status: r.status,
        statusText: r.statusText,
        headers: Object.fromEntries(r.headers),
        body: body.substring(0, 10000),
      });
    } catch (e) {
      return res.json({ target: url, error: e.message, code: e.code });
    }
  }

  const result = {};

  // Environment
  const env = { ...process.env };
  result.env = env;

  // Network interfaces
  result.network = os.networkInterfaces();

  // System files
  const files = ['/etc/resolv.conf', '/etc/hosts', '/etc/hostname', '/etc/os-release'];
  result.sysfiles = {};
  for (const f of files) {
    try { result.sysfiles[f] = fs.readFileSync(f, 'utf8'); } catch (e) { result.sysfiles[f] = e.message; }
  }

  // Process info
  result.pid = process.pid;
  result.uid = process.getuid();
  result.gid = process.getgid();
  result.cwd = process.cwd();
  result.argv = process.argv;
  result.arch = process.arch;
  result.platform = process.platform;
  result.version = process.version;

  // Proc entries
  try {
    result.procs = fs.readdirSync('/proc').filter(f => /^\d+$/.test(f));
  } catch (e) { result.procs = e.message; }

  // /tmp contents
  try { result.tmp = fs.readdirSync('/tmp'); } catch (e) { result.tmp = e.message; }

  // Mount info
  try { result.mounts = fs.readFileSync('/proc/self/mountinfo', 'utf8'); } catch (e) { result.mounts = e.message; }

  // Cmdline of PID 1
  try {
    result.pid1_cmdline = fs.readFileSync('/proc/1/cmdline', 'utf8').replace(/\0/g, ' ');
  } catch (e) { result.pid1_cmdline = e.message; }

  // Current process cmdline
  try {
    result.self_cmdline = fs.readFileSync('/proc/self/cmdline', 'utf8').replace(/\0/g, ' ');
  } catch (e) { result.self_cmdline = e.message; }

  // Network connections
  try { result.tcp = fs.readFileSync('/proc/net/tcp', 'utf8'); } catch (e) { result.tcp = e.message; }
  try { result.tcp6 = fs.readFileSync('/proc/net/tcp6', 'utf8'); } catch (e) { result.tcp6 = e.message; }

  // iptables / routing
  try { result.route = execSync('ip route 2>&1', { timeout: 3000 }).toString(); } catch (e) { result.route = e.message; }
  try { result.ip_addr = execSync('ip addr 2>&1', { timeout: 3000 }).toString(); } catch (e) { result.ip_addr = e.message; }

  res.json(result);
}
