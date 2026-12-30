export default function handler(req, res) {
  const mode = req.query.mode || 'log';
  const ts = new Date().toISOString();
  const attempt = req.headers['x-vercel-attempt'] || '?';
  const ip = req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || 'unknown';
  const tag = req.query.tag || 'default';

  console.log(`=== HIT tag=${tag} mode=${mode} attempt=${attempt} ip=${ip} method=${req.method} ===`);

  if (mode === 'redirect') {
    const target = req.query.target || 'http://169.254.169.254/latest/meta-data/iam/security-credentials/';
    console.log(`REDIRECT tag=${tag} attempt=${attempt} → ${target}`);
    res.writeHead(302, { Location: target });
    res.end();
    return;
  }

  if (mode === 'log') {
    console.log(`LOG tag=${tag} attempt=${attempt} body=${JSON.stringify(req.body).substring(0, 200)}`);
    res.status(200).json({ received: true, timestamp: ts, tag, attempt });
    return;
  }

  res.status(200).json({ received: true, timestamp: ts, mode, tag, attempt });
}
