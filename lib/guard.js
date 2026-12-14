const { COOKIE_NAME, parseCookies, sendJson, verifySessionToken } = require('./auth');
const { getUser, sanitizeUser } = require('./store');

async function getAuthenticatedContext(req) {
  const cookies = parseCookies(req.headers && req.headers.cookie);
  const token = cookies[COOKIE_NAME];
  if (!token) return { error: 'missing' };

  const session = verifySessionToken(token);
  if (!session || !session.sid) return { error: 'expired' };

  const user = await getUser(session.u);
  if (!user || user.status !== 'approved') return { error: 'invalid' };

  const nowSec = Math.floor(Date.now() / 1000);
  const active = Array.isArray(user.activeSessions) ? user.activeSessions : [];
  const entry = active.find((s) => s && s.sid === session.sid);
  if (!entry) return { error: 'replaced' };
  if (entry.expiresAt && entry.expiresAt <= nowSec) return { error: 'expired' };

  return { user, session, error: null };
}

async function getAuthenticatedUser(req) {
  const ctx = await getAuthenticatedContext(req);
  return ctx && ctx.user ? ctx.user : null;
}

async function requireAuth(req, res, { adminOnly = false } = {}) {
  try {
    const ctx = await getAuthenticatedContext(req);
    if (!ctx || !ctx.user) {
      const code = ctx && ctx.error === 'expired' ? 'SESSION_EXPIRED' : 'UNAUTHORIZED';
      const msg = code === 'SESSION_EXPIRED'
        ? 'Your 1-hour session has expired. Please sign in again.'
        : 'Authentication required or session replaced.';
      sendJson(res, 401, { ok: false, code, error: msg });
      return null;
    }
    if (adminOnly && ctx.user.role !== 'admin') {
      sendJson(res, 403, { ok: false, error: 'Admin access required.' });
      return null;
    }
    req.sessionId = ctx.session.sid;
    req.sessionExpiresAt = ctx.session.exp;
    return ctx.user;
  } catch (err) {
    sendJson(res, err.statusCode || 500, { ok: false, error: err.message || 'Server error.' });
    return null;
  }
}

module.exports = {
  getAuthenticatedContext,
  getAuthenticatedUser,
  requireAuth,
  sanitizeUser,
};
