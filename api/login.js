const {
  FACE_DISTANCE_THRESHOLD,
  SESSION_TTL_SECONDS,
  buildSessionCookie,
  faceEuclideanDistance,
  normalizeFaceDescriptor,
  normalizeUsername,
  readJsonBody,
  sanitizeFacePhoto,
  sendJson,
  signSession,
  verifyPassword,
} = require('../lib/auth');
const { normalizeSessionLimit } = require('../lib/modules');
const { ensureBootstrapAdmin, getUser, sanitizeUser, saveUser } = require('../lib/store');

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return sendJson(res, 405, { ok: false, error: 'Method not allowed.' });
  }

  try {
    await ensureBootstrapAdmin();

    const body = await readJsonBody(req);
    const username = normalizeUsername(body.username);
    const password = String(body.password || '');

    if (!username || !password) {
      return sendJson(res, 400, { ok: false, error: 'Enter your username and password.' });
    }

    const user = await getUser(username);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return sendJson(res, 401, { ok: false, error: 'Username or password is incorrect.' });
    }

    if (user.status === 'pending') {
      return sendJson(res, 403, {
        ok: false,
        code: 'PENDING_APPROVAL',
        error: 'Your account is pending admin approval.',
      });
    }

    if (user.status !== 'approved') {
      return sendJson(res, 403, {
        ok: false,
        code: 'DISABLED',
        error: 'Your account has been disabled by an admin.',
      });
    }

    const faceRequired = typeof user.faceRequired === 'boolean'
      ? user.faceRequired
      : user.role !== 'admin';
    const submittedDescriptor = normalizeFaceDescriptor(body.faceDescriptor);
    const submittedPhoto = sanitizeFacePhoto(body.facePhoto);
    const hasEnrolledFace = Array.isArray(user.faceDescriptor) && user.faceDescriptor.length === 128;

    if (faceRequired) {
      if (hasEnrolledFace) {
        if (!submittedDescriptor) {
          return sendJson(res, 403, {
            ok: false,
            code: 'FACE_REQUIRED',
            error: 'Face verification is required. Capture your face and try again.',
          });
        }
        const distance = faceEuclideanDistance(user.faceDescriptor, submittedDescriptor);
        if (distance > FACE_DISTANCE_THRESHOLD) {
          return sendJson(res, 401, {
            ok: false,
            code: 'FACE_MISMATCH',
            error: 'Face did not match your enrolled profile. Ensure good lighting and try again.',
          });
        }
      } else {
        if (!submittedDescriptor) {
          return sendJson(res, 403, {
            ok: false,
            code: 'FACE_ENROLL_REQUIRED',
            error: 'Face enrollment is required for your account. Capture your face to enroll and sign in.',
          });
        }
        user.faceDescriptor = submittedDescriptor;
        if (submittedPhoto) user.facePhoto = submittedPhoto;
      }
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const nowIso = new Date().toISOString();
    const limit = normalizeSessionLimit(user.sessionLimit, user.role === 'admin' ? 5 : 1);
    const existingSessions = Array.isArray(user.activeSessions)
      ? user.activeSessions.filter((s) => s && s.sid && (!s.expiresAt || s.expiresAt > nowSec))
      : [];

    const { token, sid } = signSession(user.username, user.role);
    existingSessions.push({
      sid,
      createdAt: nowIso,
      expiresAt: nowSec + SESSION_TTL_SECONDS,
    });

    user.sessionLimit = limit;
    user.activeSessions = existingSessions.slice(-limit);
    user.lastLoginAt = nowIso;
    if (submittedPhoto) user.lastLoginPhoto = submittedPhoto;
    await saveUser(user);

    return sendJson(
      res,
      200,
      { ok: true, user: sanitizeUser(user), sessionExpiresAt: nowSec + SESSION_TTL_SECONDS },
      { 'Set-Cookie': buildSessionCookie(req, token) }
    );
  } catch (err) {
    return sendJson(res, err.statusCode || 500, { ok: false, error: err.message || 'Could not sign in.' });
  }
};
