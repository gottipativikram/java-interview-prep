// Vercel Edge Routing Middleware: enforces signed session cookies, concurrent session limits, and per-user module access.
export const config = {
  matcher: ['/((?!login\\.html|api/|favicon\\.ico|manifest\\.webmanifest|sw\\.js|icons/).*)'],
};

const COOKIE_NAME = 'jip_auth';
const USERS_HASH_KEY = 'jip:users';
const encoder = new TextEncoder();

const PATH_TO_MODULE = {
  '/': 'FULL',
  '/index.html': 'FULL',
  '/Interview-Prep.html': 'FULL',
  '/downloads/Java-Interview-Prep.apk': 'FULL',
  '/Interview-Guide-Concise.pdf': 'PDF',
  '/Interview-Guide-InDepth.pdf': 'PDF',
  '/Topic-A-Core-Java.html': 'A',
  '/videos/01-Core-Java.mp4': 'A',
  '/Topic-B-Java8-Streams.html': 'B',
  '/videos/02-Java8-Streams-Coding.mp4': 'B',
  '/Topic-C-Spring-Boot.html': 'C',
  '/videos/03-Spring-Boot-JPA-Testing.mp4': 'C',
  '/Topic-D-Security-Microservices.html': 'D',
  '/videos/04-Security-Microservices.mp4': 'D',
  '/Topic-E-SQL-Angular-HR.html': 'E',
  '/videos/05-SQL-Angular-Interview-Delivery.mp4': 'E',
  '/Topic-F-Production-Scenarios.html': 'F',
  '/videos/06-Production-Scenarios.mp4': 'F',
  '/Topic-G-Practice-Programs.html': 'G',
  '/videos/07-Practice-Programs.mp4': 'G',
};

function parseCookie(header, name) {
  if (!header) return null;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

function base64UrlToBytes(b64url) {
  const pad = '='.repeat((4 - (b64url.length % 4)) % 4);
  const b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function verifySessionToken(token, secret) {
  if (!token || !secret) return null;
  const dot = token.indexOf('.');
  if (dot <= 0) return null;
  const payloadB64 = token.slice(0, dot);
  const sigB64 = token.slice(dot + 1);

  try {
    const key = await crypto.subtle.importKey(
      'raw',
      encoder.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const ok = await crypto.subtle.verify(
      'HMAC',
      key,
      base64UrlToBytes(sigB64),
      encoder.encode(payloadB64)
    );
    if (!ok) return null;

    const json = new TextDecoder().decode(base64UrlToBytes(payloadB64));
    const data = JSON.parse(json);
    const now = Math.floor(Date.now() / 1000);
    if (!data || !data.u || !data.sid || !data.exp || data.exp < now) return null;
    return data;
  } catch {
    return null;
  }
}

async function fetchUserFromKv(username) {
  const url = (process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/+$/, '');
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) return null;

  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(['HGET', USERS_HASH_KEY, username]),
    });
    if (!res.ok) return null;
    const body = await res.json();
    if (!body || !body.result) return null;
    return JSON.parse(body.result);
  } catch {
    return null;
  }
}

function redirectToLogin(url, reason = '') {
  const login = new URL('/login.html', url);
  if (url.pathname !== '/' && url.pathname !== '/index.html') {
    login.searchParams.set('next', url.pathname);
  }
  if (reason) login.searchParams.set('reason', reason);
  return Response.redirect(login, 307);
}

const DOWNLOAD_PATHS = new Set([
  '/Interview-Guide-Concise.pdf',
  '/Interview-Guide-InDepth.pdf',
  '/downloads/Java-Interview-Prep.apk',
]);

function canAccessPath(user, pathname) {
  if (pathname === '/admin.html') return user.role === 'admin';
  if (pathname === '/modules.html') return true;
  if (user.role === 'admin') return true;

  if (DOWNLOAD_PATHS.has(pathname) && !user.allowDownloads) {
    return false;
  }

  const required = PATH_TO_MODULE[pathname];
  if (!required) return true;
  if (!Array.isArray(user.allowedModules)) return true;
  return user.allowedModules.includes(required);
}

export default async function middleware(request) {
  const url = new URL(request.url);
  const secret = process.env.SESSION_SECRET || process.env.AUTH_TOKEN;
  const rawToken = parseCookie(request.headers.get('cookie'), COOKIE_NAME);
  const session = await verifySessionToken(rawToken, secret);

  if (!session) {
    return redirectToLogin(url, rawToken ? 'session_expired' : '');
  }

  const user = await fetchUserFromKv(session.u);
  if (!user || user.status !== 'approved') {
    return redirectToLogin(url);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const active = Array.isArray(user.activeSessions) ? user.activeSessions : [];
  const entry = active.find((s) => s && s.sid === session.sid);
  if (!entry) {
    return redirectToLogin(url, 'session_replaced');
  }
  if (entry.expiresAt && entry.expiresAt <= nowSec) {
    return redirectToLogin(url, 'session_expired');
  }

  if (url.pathname === '/admin.html' && user.role !== 'admin') {
    return Response.redirect(new URL('/', url), 307);
  }

  if (!canAccessPath(user, url.pathname)) {
    if (url.pathname === '/' || url.pathname === '/index.html' || url.pathname === '/Interview-Prep.html' || url.pathname.endsWith('.html')) {
      const dest = new URL('/modules.html', url);
      if (url.pathname !== '/' && url.pathname !== '/index.html') {
        dest.searchParams.set('denied', PATH_TO_MODULE[url.pathname] || 'module');
      }
      return Response.redirect(dest, 307);
    }
    return new Response('Forbidden: module access not granted.', { status: 403 });
  }
}
