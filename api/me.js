const { sendJson } = require('../lib/auth');
const { requireAuth, sanitizeUser } = require('../lib/guard');
const { MODULES } = require('../lib/modules');

module.exports = async (req, res) => {
  if (req.method !== 'GET') {
    return sendJson(res, 405, { ok: false, error: 'Method not allowed.' });
  }
  const user = await requireAuth(req, res);
  if (!user) return;
  return sendJson(res, 200, {
    ok: true,
    user: sanitizeUser(user),
    modules: MODULES,
    sessionExpiresAt: req.sessionExpiresAt || null,
  });
};
