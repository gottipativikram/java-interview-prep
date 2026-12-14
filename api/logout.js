const { COOKIE_NAME, buildSessionCookie, parseCookies, verifySessionToken } = require('../lib/auth');
const { getUser, saveUser } = require('../lib/store');

module.exports = async (req, res) => {
  try {
    const cookies = parseCookies(req.headers && req.headers.cookie);
    const session = verifySessionToken(cookies[COOKIE_NAME]);
    if (session && session.u && session.sid) {
      const user = await getUser(session.u);
      if (user && Array.isArray(user.activeSessions)) {
        user.activeSessions = user.activeSessions.filter((s) => s && s.sid !== session.sid);
        await saveUser(user);
      }
    }
  } catch {
    // Always clear the browser cookie even if store cleanup fails
  }

  res.setHeader('Set-Cookie', buildSessionCookie(req, '', 0));
  res.setHeader('Cache-Control', 'no-store');
  res.statusCode = 302;
  res.setHeader('Location', '/login.html');
  res.end();
};
