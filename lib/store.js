const fs = require('fs');
const path = require('path');
const { hashPassword, normalizeUsername, verifyPassword } = require('./auth');
const { ALL_MODULE_IDS, getEffectiveModules, normalizeSessionLimit } = require('./modules');

const USERS_HASH_KEY = 'jip:users';
const LOCAL_STORE_PATH = path.join(__dirname, '..', 'data', 'users.json');

function getKvConfig() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  if (url && token) return { url: url.replace(/\/+$/, ''), token };
  return null;
}

async function kvCommand(...args) {
  const kv = getKvConfig();
  if (!kv) throw new Error('KV store is not configured.');
  const res = await fetch(kv.url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${kv.token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(args),
  });
  if (!res.ok) {
    throw new Error(`KV request failed (${res.status})`);
  }
  const body = await res.json();
  if (body.error) throw new Error(body.error);
  return body.result;
}

function readLocalUsersMap() {
  try {
    if (!fs.existsSync(LOCAL_STORE_PATH)) return {};
    const parsed = JSON.parse(fs.readFileSync(LOCAL_STORE_PATH, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function writeLocalUsersMap(map) {
  fs.mkdirSync(path.dirname(LOCAL_STORE_PATH), { recursive: true });
  fs.writeFileSync(LOCAL_STORE_PATH, JSON.stringify(map, null, 2), { mode: 0o600 });
}

function ensureLocalModeAllowed() {
  if (getKvConfig()) return;
  if (process.env.VERCEL) {
    const err = new Error('Database not configured. Set KV_REST_API_URL and KV_REST_API_TOKEN (or Upstash Redis env vars) in Vercel.');
    err.statusCode = 503;
    throw err;
  }
}

async function getUser(username) {
  const key = normalizeUsername(username);
  if (!key) return null;
  ensureLocalModeAllowed();
  if (getKvConfig()) {
    const raw = await kvCommand('HGET', USERS_HASH_KEY, key);
    if (!raw) return null;
    try { return JSON.parse(raw); } catch { return null; }
  }
  const map = readLocalUsersMap();
  return map[key] || null;
}

async function saveUser(user) {
  const key = normalizeUsername(user.username);
  const record = { ...user, username: key };
  ensureLocalModeAllowed();
  if (getKvConfig()) {
    await kvCommand('HSET', USERS_HASH_KEY, key, JSON.stringify(record));
    return record;
  }
  const map = readLocalUsersMap();
  map[key] = record;
  writeLocalUsersMap(map);
  return record;
}

async function deleteUser(username) {
  const key = normalizeUsername(username);
  ensureLocalModeAllowed();
  if (getKvConfig()) {
    await kvCommand('HDEL', USERS_HASH_KEY, key);
    return;
  }
  const map = readLocalUsersMap();
  delete map[key];
  writeLocalUsersMap(map);
}

async function listUsers() {
  ensureLocalModeAllowed();
  if (getKvConfig()) {
    const raw = await kvCommand('HGETALL', USERS_HASH_KEY);
    const out = [];
    if (Array.isArray(raw)) {
      for (let i = 0; i < raw.length; i += 2) {
        try { out.push(JSON.parse(raw[i + 1])); } catch {}
      }
    } else if (raw && typeof raw === 'object') {
      for (const val of Object.values(raw)) {
        try { out.push(typeof val === 'string' ? JSON.parse(val) : val); } catch {}
      }
    }
    return out;
  }
  return Object.values(readLocalUsersMap());
}

function getBootstrapAdminEnv() {
  const username = normalizeUsername(process.env.ADMIN_USER || process.env.LOGIN_USER);
  const password = process.env.ADMIN_PASS || process.env.LOGIN_PASS;
  if (!username || !password) return null;
  return { username, password: String(password) };
}

async function ensureBootstrapAdmin() {
  const envAdmin = getBootstrapAdminEnv();
  if (!envAdmin) return null;
  const existing = await getUser(envAdmin.username);
  if (existing) {
    // Keep env-configured admin active and ensure password stays synced if env changed
    let changed = false;
    if (existing.role !== 'admin') { existing.role = 'admin'; changed = true; }
    if (existing.status !== 'approved') { existing.status = 'approved'; changed = true; }
    if (!verifyPassword(envAdmin.password, existing.passwordHash)) {
      existing.passwordHash = hashPassword(envAdmin.password);
      changed = true;
    }
    if (!Array.isArray(existing.allowedModules)) {
      existing.allowedModules = [...ALL_MODULE_IDS];
      changed = true;
    }
    if (!existing.sessionLimit) {
      existing.sessionLimit = 5;
      changed = true;
    }
    if (typeof existing.faceRequired !== 'boolean') {
      existing.faceRequired = false;
      changed = true;
    }
    return changed ? saveUser(existing) : existing;
  }
  return saveUser({
    username: envAdmin.username,
    passwordHash: hashPassword(envAdmin.password),
    role: 'admin',
    status: 'approved',
    sessionLimit: 5,
    activeSessions: [],
    allowedModules: [...ALL_MODULE_IDS],
    allowDownloads: true,
    faceRequired: false,
    faceDescriptor: null,
    facePhoto: null,
    lastLoginPhoto: null,
    lastLoginAt: null,
    createdAt: new Date().toISOString(),
    approvedAt: new Date().toISOString(),
    approvedBy: 'system',
  });
}

function sanitizeUser(user) {
  if (!user) return null;
  const nowSec = Math.floor(Date.now() / 1000);
  const activeSessions = Array.isArray(user.activeSessions)
    ? user.activeSessions.filter((s) => s && s.sid && (!s.expiresAt || s.expiresAt > nowSec))
    : [];
  const faceRequired = typeof user.faceRequired === 'boolean'
    ? user.faceRequired
    : user.role !== 'admin';
  return {
    username: user.username,
    role: user.role,
    status: user.status,
    sessionLimit: normalizeSessionLimit(user.sessionLimit, user.role === 'admin' ? 5 : 1),
    activeSessionsCount: activeSessions.length,
    allowedModules: getEffectiveModules(user),
    allowDownloads: user.role === 'admin' ? true : Boolean(user.allowDownloads),
    faceRequired,
    faceEnrolled: Array.isArray(user.faceDescriptor) && user.faceDescriptor.length === 128,
    facePhoto: user.facePhoto || null,
    lastLoginPhoto: user.lastLoginPhoto || null,
    lastLoginAt: user.lastLoginAt || null,
    createdAt: user.createdAt || null,
    approvedAt: user.approvedAt || null,
    approvedBy: user.approvedBy || null,
  };
}

module.exports = {
  getKvConfig,
  getUser,
  saveUser,
  deleteUser,
  listUsers,
  ensureBootstrapAdmin,
  sanitizeUser,
};
