const {
  hashPassword,
  isValidUsername,
  normalizeFaceDescriptor,
  normalizeUsername,
  readJsonBody,
  sanitizeFacePhoto,
  sendJson,
} = require('../lib/auth');
const { ALL_MODULE_IDS } = require('../lib/modules');
const { ensureBootstrapAdmin, getUser, listUsers, saveUser, sanitizeUser } = require('../lib/store');

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return sendJson(res, 405, { ok: false, error: 'Method not allowed.' });
  }

  try {
    await ensureBootstrapAdmin();

    const body = await readJsonBody(req);
    const username = normalizeUsername(body.username);
    const password = String(body.password || '');
    const faceDescriptor = normalizeFaceDescriptor(body.faceDescriptor);
    const facePhoto = sanitizeFacePhoto(body.facePhoto);

    if (!isValidUsername(username)) {
      return sendJson(res, 400, {
        ok: false,
        error: 'Username must be 3-32 characters (letters, numbers, ., _, -).',
      });
    }

    if (password.length < 6 || password.length > 128) {
      return sendJson(res, 400, {
        ok: false,
        error: 'Password must be between 6 and 128 characters.',
      });
    }

    const existing = await getUser(username);
    if (existing) {
      return sendJson(res, 409, { ok: false, error: 'That username is already taken.' });
    }

    const allUsers = await listUsers();
    const isFirstLocalAdmin = !process.env.VERCEL && allUsers.length === 0;

    if (!isFirstLocalAdmin && !faceDescriptor) {
      return sendJson(res, 400, {
        ok: false,
        code: 'FACE_REQUIRED',
        error: 'Face capture is required to register. Allow camera access and capture your face.',
      });
    }

    const now = new Date().toISOString();
    const created = await saveUser({
      username,
      passwordHash: hashPassword(password),
      role: isFirstLocalAdmin ? 'admin' : 'user',
      status: isFirstLocalAdmin ? 'approved' : 'pending',
      sessionLimit: isFirstLocalAdmin ? 5 : 1,
      activeSessions: [],
      allowedModules: [...ALL_MODULE_IDS],
      allowDownloads: isFirstLocalAdmin,
      faceRequired: !isFirstLocalAdmin,
      faceDescriptor: faceDescriptor || null,
      facePhoto: facePhoto || null,
      lastLoginPhoto: null,
      lastLoginAt: null,
      createdAt: now,
      approvedAt: isFirstLocalAdmin ? now : null,
      approvedBy: isFirstLocalAdmin ? 'system' : null,
    });

    return sendJson(res, 201, {
      ok: true,
      pending: created.status === 'pending',
      message: created.status === 'approved'
        ? 'Admin account created. You can sign in now.'
        : 'Account created with your face profile. Waiting for an admin to approve your access.',
      user: sanitizeUser(created),
    });
  } catch (err) {
    return sendJson(res, err.statusCode || 500, { ok: false, error: err.message || 'Could not register.' });
  }
};
