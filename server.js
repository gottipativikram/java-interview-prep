const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;

function loadEnvFile(filename) {
  const full = path.join(ROOT, filename);
  if (!fs.existsSync(full)) return;
  const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = val;
  }
}

loadEnvFile('.env');
loadEnvFile('.env.local');

const { getAuthenticatedContext } = require('./lib/guard');
const { canUserAccessPath, getRequiredModuleForPath } = require('./lib/modules');
const { ensureBootstrapAdmin, listUsers } = require('./lib/store');

const apiRoutes = {
  '/api/login': require('./api/login'),
  '/api/register': require('./api/register'),
  '/api/logout': require('./api/logout'),
  '/api/me': require('./api/me'),
  '/api/compile': require('./api/compile'),
  '/api/admin/users': require('./api/admin/users'),
};

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.pdf': 'application/pdf',
  '.mp4': 'video/mp4',
  '.apk': 'application/vnd.android.package-archive',
};

const PUBLIC_PATHS = new Set([
  '/login.html',
  '/favicon.ico',
  '/manifest.webmanifest',
  '/sw.js',
]);

const BLOCKED_PREFIXES = ['/api/', '/lib/', '/data/', '/.git', '/.env'];
const BLOCKED_EXACT = new Set([
  '/server.js',
  '/middleware.js',
  '/package.json',
  '/package-lock.json',
  '/.gitignore',
  '/.env.example',
]);

function isPublicAsset(pathname) {
  return PUBLIC_PATHS.has(pathname) || pathname.startsWith('/icons/');
}

function redirect(res, location, status = 307) {
  res.statusCode = status;
  res.setHeader('Location', location);
  res.setHeader('Cache-Control', 'no-store');
  res.end();
}

function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'text/plain' });
    return res.end('Method Not Allowed');
  }

  let target = pathname === '/' ? '/index.html' : pathname;
  if (BLOCKED_EXACT.has(target) || BLOCKED_PREFIXES.some(p => target.startsWith(p))) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Not Found');
  }

  const filePath = path.resolve(ROOT, '.' + target);
  if (filePath !== ROOT && !filePath.startsWith(ROOT + path.sep)) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('Forbidden');
  }

  fs.stat(filePath, (err, stat) => {
    if (err || !stat.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Not Found');
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME[ext] || 'application/octet-stream';
    const range = req.headers.range;

    if (range) {
      const match = /^bytes=(\d*)-(\d*)$/.exec(range);
      if (!match) {
        res.writeHead(416, { 'Content-Range': `bytes */${stat.size}` });
        return res.end();
      }
      const start = match[1] ? Number(match[1]) : 0;
      const end = match[2] ? Math.min(Number(match[2]), stat.size - 1) : stat.size - 1;
      if (start > end || start >= stat.size) {
        res.writeHead(416, { 'Content-Range': `bytes */${stat.size}` });
        return res.end();
      }
      res.writeHead(206, {
        'Content-Range': `bytes ${start}-${end}/${stat.size}`,
        'Accept-Ranges': 'bytes',
        'Content-Length': end - start + 1,
        'Content-Type': contentType,
      });
      if (req.method === 'HEAD') return res.end();
      return fs.createReadStream(filePath, { start, end }).pipe(res);
    }

    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': stat.size,
      'Accept-Ranges': 'bytes',
      ...(ext === '.pdf' || ext === '.mp4' ? { 'Content-Disposition': 'inline' } : {}),
      ...(ext === '.html' ? { 'Cache-Control': 'no-store' } : {}),
    });
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(filePath).pipe(res);
  });
}

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '127.0.0.1';

async function handleRequest(req, res) {
  let pathname;
  try {
    pathname = decodeURIComponent(new URL(req.url, `http://${HOST}:${PORT}`).pathname);
  } catch {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Bad Request');
  }

  if (apiRoutes[pathname]) {
    return apiRoutes[pathname](req, res);
  }

  if (!isPublicAsset(pathname)) {
    const ctx = await getAuthenticatedContext(req);
    const user = ctx && ctx.user ? ctx.user : null;
    if (!user) {
      const qs = new URLSearchParams();
      if (pathname !== '/' && pathname !== '/index.html') qs.set('next', pathname);
      if (ctx && ctx.error === 'expired') qs.set('reason', 'session_expired');
      else if (ctx && ctx.error === 'replaced') qs.set('reason', 'session_replaced');
      const q = qs.toString();
      return redirect(res, `/login.html${q ? `?${q}` : ''}`);
    }
    if (pathname === '/admin.html' && user.role !== 'admin') {
      return redirect(res, '/');
    }
    if (!canUserAccessPath(user, pathname)) {
      if (pathname === '/' || pathname === '/index.html' || pathname === '/Interview-Prep.html' || pathname.endsWith('.html')) {
        const mod = getRequiredModuleForPath(pathname);
        const query = (pathname !== '/' && pathname !== '/index.html' && mod) ? `?denied=${encodeURIComponent(mod)}` : '';
        return redirect(res, `/modules.html${query}`);
      }
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      return res.end('Forbidden: downloads and restricted files are disabled for your account.');
    }
  }

  return serveStatic(req, res, pathname);
}

const server = http.createServer(handleRequest);

async function start() {
  await ensureBootstrapAdmin();
  const users = await listUsers();
  const hasAdmin = users.some(u => u.role === 'admin' && u.status === 'approved');
  server.listen(PORT, HOST, () => {
    console.log(`Serving ${ROOT} at http://${HOST}:${PORT}`);
    if (!hasAdmin) {
      console.log('No admin account found yet: register the first account at /login.html to create the local admin, or set ADMIN_USER & ADMIN_PASS in .env.local.');
    }
  });
}

if (require.main === module) {
  start().catch((err) => {
    console.error('Failed to start server:', err);
    process.exit(1);
  });
}

module.exports = { handleRequest, start };
