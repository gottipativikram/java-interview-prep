const {
  hashPassword,
  isValidUsername,
  normalizeUsername,
  readJsonBody,
  sendJson,
} = require('../../lib/auth');
const { requireAuth, sanitizeUser } = require('../../lib/guard');
const {
  ALL_MODULE_IDS,
  MODULES,
  normalizeAllowedModules,
  normalizeSessionLimit,
} = require('../../lib/modules');
const { deleteUser, getUser, listUsers, saveUser } = require('../../lib/store');

const STATUS_ORDER = { pending: 0, approved: 1, disabled: 2 };

module.exports = async (req, res) => {
  const admin = await requireAuth(req, res, { adminOnly: true });
  if (!admin) return;

  try {
    if (req.method === 'GET') {
      const users = (await listUsers())
        .map(sanitizeUser)
        .sort((a, b) => {
          const s = (STATUS_ORDER[a.status] ?? 9) - (STATUS_ORDER[b.status] ?? 9);
          if (s !== 0) return s;
          return (b.createdAt || '').localeCompare(a.createdAt || '');
        });
      return sendJson(res, 200, {
        ok: true,
        users,
        currentUser: sanitizeUser(admin),
        modules: MODULES,
        sessionExpiresAt: req.sessionExpiresAt || null,
      });
    }

    if (req.method !== 'POST') {
      return sendJson(res, 405, { ok: false, error: 'Method not allowed.' });
    }

    const body = await readJsonBody(req);
    const action = String(body.action || '');
    const username = normalizeUsername(body.username);

    if (action === 'create') {
      const password = String(body.password || '');
      const role = body.role === 'admin' ? 'admin' : 'user';
      const sessionLimit = normalizeSessionLimit(body.sessionLimit, role === 'admin' ? 5 : 1);
      const allowedModules = role === 'admin'
        ? [...ALL_MODULE_IDS]
        : normalizeAllowedModules(body.allowedModules, ALL_MODULE_IDS);
      const allowDownloads = role === 'admin' ? true : Boolean(body.allowDownloads);
      const faceRequired = typeof body.faceRequired === 'boolean' ? body.faceRequired : false;

      if (!isValidUsername(username)) {
        return sendJson(res, 400, { ok: false, error: 'Username must be 3-32 characters (letters, numbers, ., _, -).' });
      }
      if (password.length < 6 || password.length > 128) {
        return sendJson(res, 400, { ok: false, error: 'Password must be between 6 and 128 characters.' });
      }
      if (await getUser(username)) {
        return sendJson(res, 409, { ok: false, error: 'That username already exists.' });
      }
      const now = new Date().toISOString();
      const created = await saveUser({
        username,
        passwordHash: hashPassword(password),
        role,
        status: 'approved',
        sessionLimit,
        activeSessions: [],
        allowedModules,
        allowDownloads,
        faceRequired,
        faceDescriptor: null,
        facePhoto: null,
        lastLoginPhoto: null,
        lastLoginAt: null,
        createdAt: now,
        approvedAt: now,
        approvedBy: admin.username,
      });
      return sendJson(res, 201, { ok: true, user: sanitizeUser(created) });
    }

    if (!username) {
      return sendJson(res, 400, { ok: false, error: 'Username is required.' });
    }

    const target = await getUser(username);
    if (!target) {
      return sendJson(res, 404, { ok: false, error: 'User not found.' });
    }

    if (action === 'approve') {
      target.status = 'approved';
      target.approvedAt = new Date().toISOString();
      target.approvedBy = admin.username;
      if (body.sessionLimit !== undefined) {
        target.sessionLimit = normalizeSessionLimit(body.sessionLimit, 1);
      }
      if (Array.isArray(body.allowedModules)) {
        target.allowedModules = normalizeAllowedModules(body.allowedModules, ALL_MODULE_IDS);
      }
      if (typeof body.faceRequired === 'boolean') {
        target.faceRequired = body.faceRequired;
      }
      if (typeof body.allowDownloads === 'boolean') {
        target.allowDownloads = target.role === 'admin' ? true : body.allowDownloads;
      }
      const saved = await saveUser(target);
      return sendJson(res, 200, { ok: true, user: sanitizeUser(saved) });
    }

    if (action === 'update-access') {
      const limit = normalizeSessionLimit(body.sessionLimit, target.sessionLimit || 1);
      target.sessionLimit = limit;
      if (Array.isArray(body.allowedModules)) {
        target.allowedModules = target.role === 'admin'
          ? [...ALL_MODULE_IDS]
          : normalizeAllowedModules(body.allowedModules, ALL_MODULE_IDS);
      }
      if (typeof body.faceRequired === 'boolean') {
        target.faceRequired = body.faceRequired;
      }
      if (typeof body.allowDownloads === 'boolean') {
        target.allowDownloads = target.role === 'admin' ? true : body.allowDownloads;
      }
      if (Array.isArray(target.activeSessions) && target.activeSessions.length > limit) {
        target.activeSessions = target.activeSessions.slice(-limit);
      }
      const saved = await saveUser(target);
      return sendJson(res, 200, { ok: true, user: sanitizeUser(saved) });
    }

    if (action === 'clear-face') {
      target.faceDescriptor = null;
      target.facePhoto = null;
      target.lastLoginPhoto = null;
      target.faceRequired = true;
      target.activeSessions = [];
      const saved = await saveUser(target);
      return sendJson(res, 200, { ok: true, user: sanitizeUser(saved) });
    }

    if (action === 'clear-sessions') {
      target.activeSessions = [];
      const saved = await saveUser(target);
      return sendJson(res, 200, { ok: true, user: sanitizeUser(saved) });
    }

    if (action === 'disable') {
      if (target.username === admin.username) {
        return sendJson(res, 400, { ok: false, error: 'You cannot disable your own admin account.' });
      }
      target.status = 'disabled';
      target.activeSessions = [];
      const saved = await saveUser(target);
      return sendJson(res, 200, { ok: true, user: sanitizeUser(saved) });
    }

    if (action === 'set-role') {
      const nextRole = body.role === 'admin' ? 'admin' : 'user';
      if (target.username === admin.username && nextRole !== 'admin') {
        return sendJson(res, 400, { ok: false, error: 'You cannot remove your own admin role.' });
      }
      target.role = nextRole;
      if (nextRole === 'admin') {
        target.allowedModules = [...ALL_MODULE_IDS];
        target.allowDownloads = true;
      }
      const saved = await saveUser(target);
      return sendJson(res, 200, { ok: true, user: sanitizeUser(saved) });
    }

    if (action === 'reset-password') {
      const password = String(body.password || '');
      if (password.length < 6 || password.length > 128) {
        return sendJson(res, 400, { ok: false, error: 'Password must be between 6 and 128 characters.' });
      }
      target.passwordHash = hashPassword(password);
      const saved = await saveUser(target);
      return sendJson(res, 200, { ok: true, user: sanitizeUser(saved) });
    }

    if (action === 'delete') {
      if (target.username === admin.username) {
        return sendJson(res, 400, { ok: false, error: 'You cannot delete your own admin account.' });
      }
      await deleteUser(target.username);
      return sendJson(res, 200, { ok: true, deleted: target.username });
    }

    return sendJson(res, 400, { ok: false, error: 'Unsupported action.' });
  } catch (err) {
    return sendJson(res, err.statusCode || 500, { ok: false, error: err.message || 'Server error.' });
  }
};
