const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const COOKIE_NAME = 'jip_auth';
const SESSION_TTL_SECONDS = 60 * 60; // 1 hour per session
const FACE_DISTANCE_THRESHOLD = 0.55;
const SECRET_FILE = path.join(__dirname, '..', 'data', '.secret');

function getSessionSecret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  if (process.env.AUTH_TOKEN) return process.env.AUTH_TOKEN;

  // Local fallback: persist a random secret in data/.secret so sessions survive restarts
  try {
    if (fs.existsSync(SECRET_FILE)) {
      const saved = fs.readFileSync(SECRET_FILE, 'utf8').trim();
      if (saved) return saved;
    }
    fs.mkdirSync(path.dirname(SECRET_FILE), { recursive: true });
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(SECRET_FILE, generated, { mode: 0o600 });
    return generated;
  } catch {
    return null;
  }
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  try {
    const derived = crypto.scryptSync(String(password), salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function timingSafeEqualStr(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function b64urlEncode(input) {
  return Buffer.from(input).toString('base64url');
}

function b64urlDecode(input) {
  return Buffer.from(input, 'base64url').toString('utf8');
}

function generateSessionId() {
  return crypto.randomBytes(16).toString('hex');
}

function signSession(username, role, sid = generateSessionId()) {
  const secret = getSessionSecret();
  if (!secret) throw new Error('SESSION_SECRET is not configured.');
  const now = Math.floor(Date.now() / 1000);
  const payload = b64urlEncode(JSON.stringify({
    u: username,
    r: role,
    sid,
    iat: now,
    exp: now + SESSION_TTL_SECONDS,
  }));
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  return { token: `${payload}.${sig}`, sid };
}

function verifySessionToken(token) {
  const secret = getSessionSecret();
  if (!secret || !token || typeof token !== 'string') return null;
  const dot = token.indexOf('.');
  if (dot <= 0) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) return null;
  try {
    const data = JSON.parse(b64urlDecode(payload));
    const now = Math.floor(Date.now() / 1000);
    if (!data || !data.u || !data.exp || data.exp < now) return null;
    return data;
  } catch {
    return null;
  }
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

function isHttpsRequest(req) {
  const proto = req.headers && req.headers['x-forwarded-proto'];
  if (proto) return String(proto).split(',')[0].trim() === 'https';
  return Boolean(req.socket && req.socket.encrypted);
}

function buildSessionCookie(req, token, maxAgeSeconds = SESSION_TTL_SECONDS) {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isHttpsRequest(req)) parts.push('Secure');
  return parts.join('; ');
}

function normalizeUsername(raw) {
  return String(raw || '').trim().toLowerCase();
}

function isValidUsername(username) {
  return /^[a-z0-9._-]{3,32}$/.test(username);
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.end(JSON.stringify(data));
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 256 * 1024) req.destroy();
    });
    req.on('end', () => {
      try { resolve(raw ? JSON.parse(raw) : {}); } catch { resolve({}); }
    });
    req.on('error', () => resolve({}));
  });
}

function normalizeFaceDescriptor(input) {
  if (!Array.isArray(input) || input.length !== 128) return null;
  const out = new Array(128);
  for (let i = 0; i < 128; i++) {
    const n = Number(input[i]);
    if (!Number.isFinite(n)) return null;
    out[i] = Math.round(n * 100000) / 100000;
  }
  return out;
}

function faceEuclideanDistance(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== 128 || b.length !== 128) return Infinity;
  let sum = 0;
  for (let i = 0; i < 128; i++) {
    const d = a[i] - b[i];
    sum += d * d;
  }
  return Math.sqrt(sum);
}

function sanitizeFacePhoto(input) {
  if (typeof input !== 'string') return null;
  if (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(input)) return null;
  if (input.length > 64 * 1024) return null;
  return input;
}

module.exports = {
  COOKIE_NAME,
  SESSION_TTL_SECONDS,
  FACE_DISTANCE_THRESHOLD,
  getSessionSecret,
  hashPassword,
  verifyPassword,
  timingSafeEqualStr,
  signSession,
  generateSessionId,
  verifySessionToken,
  parseCookies,
  buildSessionCookie,
  normalizeUsername,
  isValidUsername,
  normalizeFaceDescriptor,
  faceEuclideanDistance,
  sanitizeFacePhoto,
  sendJson,
  readJsonBody,
};
