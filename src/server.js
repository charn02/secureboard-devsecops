import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { URL } from 'node:url';
import { adminOverview, audit, createTask, createUser, getUserByEmail, getUserById, listTasks, updateTask } from './db.js';
import { hashPassword, newToken, securityHeaders, validateRegistration, validateTask, verifyPassword } from './security.js';

const port = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
const sessionTtl = Number(process.env.SESSION_TTL_MINUTES || 60) * 60_000;
const sessions = new Map();
const loginAttempts = new Map();
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };

function send(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders });
  res.end(JSON.stringify(data));
}

function ipOf(req) { return req.socket.remoteAddress || 'unknown'; }
function cookies(req) { return Object.fromEntries((req.headers.cookie || '').split(';').map(v => v.trim().split('=')).filter(v => v[0])); }
function sessionFor(req) {
  const session = sessions.get(cookies(req).session);
  if (!session || session.expiresAt < Date.now()) return null;
  return session;
}
function cookie(token) {
  return `session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(sessionTtl / 1000)}${isProduction ? '; Secure' : ''}`;
}
function allowAttempt(ip) {
  const current = loginAttempts.get(ip) || { count: 0, resetAt: Date.now() + 15 * 60_000 };
  if (Date.now() > current.resetAt) { current.count = 0; current.resetAt = Date.now() + 15 * 60_000; }
  current.count += 1;
  loginAttempts.set(ip, current);
  return current.count <= 8;
}
async function body(req) {
  let data = '';
  for await (const chunk of req) {
    data += chunk;
    if (data.length > 16_384) throw new Error('Payload too large');
  }
  try { return JSON.parse(data || '{}'); } catch { throw new Error('Invalid JSON'); }
}
function requireSession(req, res) {
  const session = sessionFor(req);
  if (!session) { send(res, 401, { error: 'Authentication required.' }); return null; }
  return session;
}
function requireCsrf(req, res, session) {
  if (req.headers['x-csrf-token'] !== session.csrfToken) { send(res, 403, { error: 'Invalid CSRF token.' }); return false; }
  return true;
}
function requireAdmin(req, res, session, ip) {
  const user = getUserById(session.userId);
  if (!user || user.role !== 'admin') {
    audit(session.userId, 'admin_access_denied', ip);
    send(res, 403, { error: 'Administrator access required.' });
    return null;
  }
  return user;
}

const server = http.createServer(async (req, res) => {
  const nonce = newToken(16);
  Object.entries(securityHeaders(nonce)).forEach(([key, value]) => res.setHeader(key, value));
  const url = new URL(req.url, `http://${req.headers.host}`);
  const ip = ipOf(req);

  try {
    if (req.method === 'POST' && url.pathname === '/api/auth/register') {
      const input = await body(req);
      const errors = validateRegistration(input);
      if (errors.length) return send(res, 400, { errors });
      const email = input.email.trim().toLowerCase();
      if (getUserByEmail(email)) return send(res, 409, { error: 'An account with that email already exists.' });
      const user = createUser({ name: input.name.trim(), email, passwordHash: await hashPassword(input.password) });
      const token = newToken(); const csrfToken = newToken();
      sessions.set(token, { userId: user.id, csrfToken, expiresAt: Date.now() + sessionTtl });
      audit(user.id, 'account_registered', ip);
      return send(res, 201, { user, csrfToken }, { 'Set-Cookie': cookie(token) });
    }
    if (req.method === 'POST' && url.pathname === '/api/auth/login') {
      if (!allowAttempt(ip)) return send(res, 429, { error: 'Too many login attempts. Try again later.' }, { 'Retry-After': '900' });
      const input = await body(req); const email = String(input.email || '').trim().toLowerCase();
      const user = getUserByEmail(email);
      if (!user || !(await verifyPassword(String(input.password || ''), user.passwordHash))) { audit(user?.id, 'login_failed', ip); return send(res, 401, { error: 'Invalid email or password.' }); }
      const token = newToken(); const csrfToken = newToken();
      sessions.set(token, { userId: user.id, csrfToken, expiresAt: Date.now() + sessionTtl });
      audit(user.id, 'login_succeeded', ip);
      return send(res, 200, { user: getUserById(user.id), csrfToken }, { 'Set-Cookie': cookie(token) });
    }
    if (req.method === 'POST' && url.pathname === '/api/auth/logout') {
      const session = requireSession(req, res); if (!session) return;
      if (!requireCsrf(req, res, session)) return;
      sessions.delete(cookies(req).session); audit(session.userId, 'logout', ip);
      return send(res, 204, {}, { 'Set-Cookie': 'session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
    }
    if (req.method === 'GET' && url.pathname === '/api/me') {
      const session = requireSession(req, res); if (!session) return;
      return send(res, 200, { user: getUserById(session.userId), csrfToken: session.csrfToken });
    }
    if (req.method === 'GET' && url.pathname === '/api/tasks') {
      const session = requireSession(req, res); if (!session) return;
      return send(res, 200, { tasks: listTasks(session.userId) });
    }
    if (req.method === 'GET' && url.pathname === '/api/admin/overview') {
      const session = requireSession(req, res); if (!session) return;
      if (!requireAdmin(req, res, session, ip)) return;
      audit(session.userId, 'admin_dashboard_viewed', ip);
      return send(res, 200, adminOverview());
    }
    if (req.method === 'POST' && url.pathname === '/api/tasks') {
      const session = requireSession(req, res); if (!session || !requireCsrf(req, res, session)) return;
      const { errors, task } = validateTask(await body(req)); if (errors.length) return send(res, 400, { errors });
      const created = createTask(session.userId, task); audit(session.userId, 'task_created', ip);
      return send(res, 201, { task: created });
    }
    const match = url.pathname.match(/^\/api\/tasks\/(\d+)$/);
    if (req.method === 'PATCH' && match) {
      const session = requireSession(req, res); if (!session || !requireCsrf(req, res, session)) return;
      const { errors, task } = validateTask(await body(req)); if (errors.length) return send(res, 400, { errors });
      const updated = updateTask(session.userId, Number(match[1]), task);
      if (!updated) return send(res, 404, { error: 'Task not found.' });
      audit(session.userId, 'task_updated', ip); return send(res, 200, { task: updated });
    }
    if (req.method === 'GET' && url.pathname === '/api/health') return send(res, 200, { status: 'ok' });
    if (req.method === 'GET') {
      const safePath = url.pathname === '/' ? 'index.html' : normalize(url.pathname).replace(/^([.][.][/\\])+/, '');
      const filePath = join('public', safePath);
      const content = await readFile(filePath);
      res.writeHead(200, { 'Content-Type': MIME[extname(filePath)] || 'application/octet-stream' });
      return res.end(content);
    }
    send(res, 404, { error: 'Not found.' });
  } catch (error) {
    const status = error.message === 'Payload too large' ? 413 : error.message === 'Invalid JSON' ? 400 : 500;
    console.error(JSON.stringify({ event: 'request_error', message: error.message }));
    send(res, status, { error: status === 500 ? 'Unexpected server error.' : error.message });
  }
});

server.listen(port, () => console.log(`SecureBoard listening on http://localhost:${port}`));
