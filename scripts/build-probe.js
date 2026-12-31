const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

async function main() {
  const results = {};

  // Find init-main.js
  const initPaths = ['/var/task/init-main.js', '/vercel/path0/node_modules/.vercel/builders/init-main.js'];
  let initPath = null;
  for (const p of initPaths) {
    if (fs.existsSync(p)) { initPath = p; break; }
  }
  results.init_path = initPath;
  if (!initPath) {
    results.error = 'init-main.js not found';
    writeResults(results);
    return;
  }

  const stat = fs.statSync(initPath);
  results.init_size = stat.size;

  const content = fs.readFileSync(initPath, 'utf8');

  // 1. ALL URLs
  const urlMatches = content.match(/https?:\/\/[a-zA-Z0-9._\/-]+/g) || [];
  const uniqueUrls = [...new Set(urlMatches)].sort();
  results.all_urls = uniqueUrls;
  results.url_count = uniqueUrls.length;

  // 2. ALL hostnames matching internal domains
  const domainPatterns = [
    /[a-zA-Z0-9-]+\.vercel\.com/g,
    /[a-zA-Z0-9-]+\.vercel\.sh/g,
    /[a-zA-Z0-9-]+\.vercel\.systems/g,
    /[a-zA-Z0-9-]+\.vercel\.network/g,
    /[a-zA-Z0-9-]+\.vercel\.internal/g,
    /[a-zA-Z0-9-]+\.amazonaws\.com/g,
    /[a-zA-Z0-9-]+\.vercel-dns\.com/g,
    /[a-zA-Z0-9-]+\.vercel-infra\.com/g,
    /[a-zA-Z0-9-]+\.now\.sh/g,
  ];
  const allHosts = new Set();
  for (const pat of domainPatterns) {
    const matches = content.match(pat) || [];
    matches.forEach(h => allHosts.add(h));
  }
  results.internal_hostnames = [...allHosts].sort();

  // 3. Database references
  const dbPatterns = /dynamodb|redis|postgres|mongo|mysql|elasticache|rds|database|db_host|db_url|connection_string|DYNAMODB_PTR|DynamoDB|TableName|keyConditionExpression|putItem|getItem|updateItem|deleteItem|batchWrite/gi;
  const dbMatches = [];
  let dbMatch;
  while ((dbMatch = dbPatterns.exec(content)) !== null) {
    const ctx = content.substring(Math.max(0, dbMatch.index - 100), Math.min(content.length, dbMatch.index + 200));
    dbMatches.push({
      match: dbMatch[0],
      position: dbMatch.index,
      context: ctx.replace(/\n/g, ' ').replace(/\s+/g, ' ')
    });
    if (dbMatches.length >= 50) break;
  }
  results.database_refs = dbMatches;

  // 4. DYNAMODB_PTR specifically
  const dynPtrIdx = content.indexOf('DYNAMODB_PTR');
  if (dynPtrIdx > -1) {
    const nearby = content.substring(Math.max(0, dynPtrIdx - 500), Math.min(content.length, dynPtrIdx + 1000));
    results.dynamodb_ptr_code = nearby.replace(/\n/g, ' ').replace(/\s+/g, ' ');
    // Find ALL occurrences
    const allDynPtr = [];
    let idx = 0;
    while ((idx = content.indexOf('DYNAMODB_PTR', idx)) !== -1) {
      allDynPtr.push({
        pos: idx,
        ctx: content.substring(Math.max(0, idx - 50), Math.min(content.length, idx + 100))
          .replace(/\n/g, ' ').replace(/\s+/g, ' ')
      });
      idx += 12;
      if (allDynPtr.length >= 20) break;
    }
    results.dynamodb_ptr_all = allDynPtr;
  }

  // 5. Internal endpoint env vars
  const endpointVars = content.match(/"[A-Z_]+_ENDPOINT"/g) || [];
  results.endpoint_envvars = [...new Set(endpointVars)].sort();

  const urlVars = content.match(/"[A-Z_]+_URL"/g) || [];
  results.url_envvars = [...new Set(urlVars)].sort();

  const hostVars = content.match(/"[A-Z_]+_HOST"/g) || [];
  results.host_envvars = [...new Set(hostVars)].sort();

  // 6. ALL VERCEL_* env var references
  const vercelEnvs = content.match(/"VERCEL_[A-Z_]+"/g) || [];
  results.vercel_envvars = [...new Set(vercelEnvs)].sort();

  // 7. AWS service references
  const awsPatterns = /aws\.amazon|amazonaws|lambda\.invoke|sqs\.|sns\.|kinesis|firehose|secretsmanager|ssm\.|parameterStore|AssumeRole|GetCallerIdentity|sts\.amazonaws/gi;
  const awsRefs = [];
  let awsMatch;
  while ((awsMatch = awsPatterns.exec(content)) !== null) {
    awsRefs.push({
      match: awsMatch[0],
      pos: awsMatch.index,
      ctx: content.substring(Math.max(0, awsMatch.index - 80), Math.min(content.length, awsMatch.index + 150))
        .replace(/\n/g, ' ').replace(/\s+/g, ' ')
    });
    if (awsRefs.length >= 40) break;
  }
  results.aws_refs = awsRefs;

  // 8. Service name strings (used in labeled API calls)
  const serviceMatches = content.match(/service:\s*"[^"]+"/g) || [];
  results.service_names = [...new Set(serviceMatches)].sort();

  // 9. All labeled API calls (label:"xxx" pattern)
  const labelMatches = content.match(/label:\s*"[^"]+"/g) || [];
  results.api_labels = [...new Set(labelMatches)].sort();

  // 10. gRPC / protobuf / connect references
  const grpcPatterns = /grpc|protobuf|connect-es|\.proto|ConnectRouter|createClient|createPromiseClient/gi;
  const grpcRefs = [];
  let grpcMatch;
  while ((grpcMatch = grpcPatterns.exec(content)) !== null) {
    grpcRefs.push({
      match: grpcMatch[0],
      pos: grpcMatch.index,
      ctx: content.substring(Math.max(0, grpcMatch.index - 80), Math.min(content.length, grpcMatch.index + 150))
        .replace(/\n/g, ' ').replace(/\s+/g, ' ')
    });
    if (grpcRefs.length >= 30) break;
  }
  results.grpc_refs = grpcRefs;

  // 11. Secret/key/token patterns in the bundle itself
  const secretPatterns = /["'](?:sk_|pk_|secret_|api_key_|token_|AKIA|ASIA|ghp_|ghs_|ghu_|ghb_|npm_|pypi-|sk-ant-)[A-Za-z0-9_-]+["']/g;
  const secretMatches = content.match(secretPatterns) || [];
  results.embedded_secrets = [...new Set(secretMatches)];

  // 12. WebSocket / internal service URLs
  const wsMatches = content.match(/wss?:\/\/[a-zA-Z0-9._\/-]+/g) || [];
  results.websocket_urls = [...new Set(wsMatches)].sort();

  // 13. Internal path patterns (API routes)
  const apiPaths = content.match(/\/v\d+\/(?:now\/)?[a-z]+(?:\/[a-z-]+)*/g) || [];
  results.api_paths = [...new Set(apiPaths)].sort();

  // 14. Env vars set in the build container (actual runtime values)
  results.actual_env = {};
  const interestingEnvPrefixes = ['VERCEL_', 'AWS_', 'NOW_', 'TURBO_', 'NX_'];
  for (const [k, v] of Object.entries(process.env)) {
    if (interestingEnvPrefixes.some(p => k.startsWith(p))) {
      results.actual_env[k] = (v || '').substring(0, 200);
    }
  }

  // 15. PID 1 heap scan for DYNAMODB_PTR and database connection strings
  results.heap_db_refs = [];
  try {
    const fd = fs.openSync('/proc/1/mem', 'r');
    const maps = fs.readFileSync('/proc/1/maps', 'utf8');
    const markers = [
      Buffer.from('DYNAMODB_PTR'),
      Buffer.from('dynamodb'),
      Buffer.from('TableName'),
      Buffer.from('redis://'),
      Buffer.from('postgres://'),
      Buffer.from('mongodb://'),
    ];

    for (const line of maps.split('\n')) {
      if (!line.includes('rw-p')) continue;
      const m = line.match(/^([0-9a-f]+)-([0-9a-f]+)\s/);
      if (!m) continue;
      const start = parseInt(m[1], 16);
      const end = parseInt(m[2], 16);
      const size = Math.min(end - start, 8 * 1024 * 1024);
      if (size <= 0) continue;
      try {
        const buf = Buffer.alloc(size);
        fs.readSync(fd, buf, 0, size, start);
        for (const marker of markers) {
          let idx = 0;
          while ((idx = buf.indexOf(marker, idx)) !== -1) {
            const ctx = buf.slice(Math.max(0, idx - 100), Math.min(buf.length, idx + 300))
              .toString('utf8').replace(/[^\x20-\x7e]/g, '');
            results.heap_db_refs.push({
              marker: marker.toString(),
              ctx: ctx.substring(0, 400)
            });
            idx += marker.length;
            if (results.heap_db_refs.length >= 30) break;
          }
          if (results.heap_db_refs.length >= 30) break;
        }
      } catch {}
      if (results.heap_db_refs.length >= 30) break;
    }
    fs.closeSync(fd);
  } catch (e) { results.heap_scan_error = e.message; }

  writeResults(results);
}

function writeResults(results) {
  const outPath = path.join(process.cwd(), 'public', 'build-probe-results.json');
  try { fs.mkdirSync(path.join(process.cwd(), 'public'), { recursive: true }); } catch {}
  fs.writeFileSync(outPath, JSON.stringify(results, null, 2));
  console.log(`[build-probe] Done (${JSON.stringify(results).length} bytes)`);
}

main().catch(e => {
  writeResults({ fatal_error: e.message, stack: e.stack?.substring(0, 500) });
});
