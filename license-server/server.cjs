#!/usr/bin/env node
/**
 * Network Firewall — Online Multi-PC License Activation & Revocation Server
 * Zero external dependencies (Node.js 18+). Supports 1-PC / 3-PC / 5-PC / Unlimited seat limits & instant revocation.
 *
 * Environment Variables:
 *   PORT        (default: 4040)
 *   ADMIN_TOKEN (default: change-me-admin-token-2026)
 *   DATA_FILE   (default: ./licenses.json)
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const LICENSE_SECRET = 'NETWORK-FIREWALL-OFFLINE-VERIFY-KEY-2026-V1';
const PORT = Number(process.env.PORT || 4040);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'change-me-admin-token-2026';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'licenses.json');

const PLAN_DAYS = { TR: 14, '1Y': 365, '2Y': 730, '3Y': 1095, '5Y': 1825, LT: null };
const PLAN_LABELS = {
  TR: '14-Day Evaluation Trial',
  '1Y': '1-Year Protection Plan',
  '2Y': '2-Year Protection Plan',
  '3Y': '3-Year Protection Plan',
  '5Y': '5-Year Protection Plan',
  LT: 'Lifetime Protection License',
};

function loadDb() {
  try {
    if (fs.existsSync(DATA_FILE)) return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch {}
  return { licenses: {} };
}

function saveDb(db) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2), 'utf8');
}

function signKey(planCode, serial) {
  const clean = (serial || crypto.randomBytes(4).toString('hex'))
    .replace(/[^A-Za-z0-9]/g, '')
    .toUpperCase()
    .padEnd(8, '0')
    .slice(0, 8);
  const payload = `NF-${planCode}-${clean}`;
  const sig = crypto.createHmac('sha256', LICENSE_SECRET).update(payload).digest('hex').slice(0, 8).toUpperCase();
  return `${payload}-${sig}`;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 100_000) reject(new Error('Body too large'));
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
  });
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, X-Admin-Token',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  });
  res.end(JSON.stringify(data));
}

function createLicenseServer(dataFile = DATA_FILE) {
  let db = (() => {
    try {
      if (fs.existsSync(dataFile)) return JSON.parse(fs.readFileSync(dataFile, 'utf8'));
    } catch {}
    return { licenses: {} };
  })();
  const persist = () => fs.writeFileSync(dataFile, JSON.stringify(db, null, 2), 'utf8');

  return http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') return sendJson(res, 200, { ok: true });

    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

    if (req.method === 'GET' && url.pathname === '/') {
      const html = fs.readFileSync(path.join(__dirname, 'admin.html'), 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    }

    if (req.method === 'GET' && url.pathname === '/api/health') {
      return sendJson(res, 200, { status: 'ok', totalLicenses: Object.keys(db.licenses).length });
    }

    // Admin auth guard
    const isAdminRoute = url.pathname.startsWith('/api/admin/');
    if (isAdminRoute && req.headers['x-admin-token'] !== ADMIN_TOKEN) {
      return sendJson(res, 401, { error: 'Unauthorized: invalid X-Admin-Token' });
    }

    try {
      if (req.method === 'GET' && url.pathname === '/api/admin/licenses') {
        return sendJson(res, 200, { licenses: Object.values(db.licenses) });
      }

      if (req.method === 'POST' && url.pathname === '/api/admin/issue') {
        const body = await readJsonBody(req);
        const planCode = String(body.planCode || '1Y').toUpperCase();
        if (!PLAN_LABELS[planCode]) return sendJson(res, 400, { error: 'Invalid planCode' });
        const maxSeats = Math.max(1, Number(body.maxSeats || 1));
        const key = signKey(planCode, body.serial);
        const record = {
          licenseKey: key,
          customerName: String(body.customerName || 'Customer').trim(),
          planCode,
          planLabel: PLAN_LABELS[planCode],
          maxSeats,
          machines: [],
          revoked: false,
          issuedAt: new Date().toISOString(),
          expiresAt: PLAN_DAYS[planCode]
            ? new Date(Date.now() + PLAN_DAYS[planCode] * 86400000).toISOString()
            : null,
        };
        db.licenses[key] = record;
        persist();
        return sendJson(res, 201, { license: record });
      }

      if (req.method === 'POST' && url.pathname === '/api/admin/revoke') {
        const body = await readJsonBody(req);
        const key = String(body.licenseKey || '').trim().toUpperCase();
        const rec = db.licenses[key];
        if (!rec) return sendJson(res, 404, { error: 'License key not found' });
        rec.revoked = body.revoked !== false;
        persist();
        return sendJson(res, 200, { license: rec });
      }

      if (req.method === 'POST' && url.pathname === '/api/activate') {
        const body = await readJsonBody(req);
        const key = String(body.licenseKey || '').trim().toUpperCase();
        const fp = String(body.machineFingerprint || '').trim();
        const hostname = String(body.hostname || 'Windows-PC').trim();
        if (!key || !fp) return sendJson(res, 400, { error: 'licenseKey and machineFingerprint are required' });

        const rec = db.licenses[key];
        if (!rec) return sendJson(res, 404, { error: 'License key not registered on server' });
        if (rec.revoked) return sendJson(res, 403, { error: 'License key has been revoked by administrator' });
        if (rec.expiresAt && Date.now() > new Date(rec.expiresAt).getTime()) {
          return sendJson(res, 403, { error: 'License key has expired' });
        }

        const existing = rec.machines.find((m) => m.fingerprint === fp);
        if (!existing) {
          if (rec.machines.length >= rec.maxSeats) {
            return sendJson(res, 403, {
              error: `Seat limit reached (${rec.machines.length}/${rec.maxSeats} PCs activated). Upgrade plan or deactivate an old PC.`,
            });
          }
          rec.machines.push({ fingerprint: fp, hostname, activatedAt: new Date().toISOString() });
          persist();
        }

        return sendJson(res, 200, {
          valid: true,
          license: {
            licenseKey: rec.licenseKey,
            customerName: rec.customerName,
            planCode: rec.planCode,
            planLabel: rec.planLabel,
            seatsUsed: rec.machines.length,
            maxSeats: rec.maxSeats,
            expiresAt: rec.expiresAt,
          },
        });
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  });
}

if (require.main === module) {
  const srv = createLicenseServer(DATA_FILE);
  srv.listen(PORT, () => {
    console.log(`Network Firewall License Server listening on http://localhost:${PORT}`);
    console.log(`Admin Token: ${ADMIN_TOKEN}`);
  });
}

module.exports = { createLicenseServer };
