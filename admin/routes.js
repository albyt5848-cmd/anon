// Admin: email+password (scrypt hash from env), httpOnly session, CSRF token, lockout, audit log. No secrets in the frontend.
const crypto = require('crypto'), express = require('express'), path = require('path');
const sessions = new Map(), fails = new Map(); let audit = [], ST = {};
const TTL = 30 * 60 * 1000;
const cleanup = setInterval(() => {
  const now = Date.now();
  for (const [id, session] of sessions) if (session.exp < now) sessions.delete(id);
  for (const [ip, failure] of fails) if (failure.until < now && now - failure.last > TTL) fails.delete(ip);
}, 60 * 1000).unref();
const log = (who, act, ip) => { audit.push({ ts: Date.now(), who, act, ip }); if (audit.length > 5000) audit.shift(); ST.save && ST.save(); };
const eq = (a, b) => { const x = crypto.createHash('sha256').update(String(a)).digest(), y = crypto.createHash('sha256').update(String(b)).digest(); return crypto.timingSafeEqual(x, y); };
function verify(pw, stored) { // stored = "saltHex:hashHex" (see gen-hash.js)
  const [salt, hash] = String(stored || '').split(':'); if (!salt || !hash) return false;
  if (!/^[\da-f]{32}$/i.test(salt) || !/^[\da-f]{128}$/i.test(hash)) return false;
  const h = crypto.scryptSync(pw, Buffer.from(salt, 'hex'), 64, { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 });
  return crypto.timingSafeEqual(h, Buffer.from(hash, 'hex'));
}
module.exports = (app, st) => {
  ST = st; audit = st.audit;
  const r = express.Router(); r.use(express.json({ limit: '10kb' }));
  const allow = (process.env.ADMIN_IPS || '').split(',').map(x => x.trim()).filter(Boolean);
  r.use((q, s, n) => { s.set({ 'X-Robots-Tag': 'noindex', 'Cache-Control': 'no-store' });
    if (allow.length && !allow.includes(q.ip)) return s.sendStatus(404); n(); });
  const cookie = q => Object.fromEntries((q.headers.cookie || '').split(';').map(c => c.trim().split('=')).filter(a => a[0]));
  const auth = (q, s, n) => { const se = sessions.get(cookie(q).sid);
    if (!se || se.exp < Date.now()) return s.sendStatus(401);
    if (q.method !== 'GET' && !eq(q.get('x-csrf') || '', se.csrf)) return s.sendStatus(403);
    se.exp = Date.now() + TTL; q.se = se; n(); };
  r.post('/api/login', (q, s) => {
    const f = fails.get(q.ip) || { n: 0, until: 0, last: Date.now() };
    f.last = Date.now();
    if (f.until > Date.now()) return s.status(429).json({ error: 'locked' });
    if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD_HASH) return s.status(503).json({ error: 'not_configured' });
    const { email, password } = q.body || {};
    const ok = typeof email === 'string' && typeof password === 'string' && process.env.ADMIN_EMAIL &&
      eq(email.toLowerCase(), process.env.ADMIN_EMAIL.toLowerCase()) & verify(password, process.env.ADMIN_PASSWORD_HASH);
    if (!ok) { f.n++; if (f.n >= 5) { f.until = Date.now() + 15 * 60000; f.n = 0; } fails.set(q.ip, f); log('?', 'login_failed', q.ip);
      return setTimeout(() => s.status(401).json({ error: 'invalid' }), 600); }
    fails.delete(q.ip);
    const sid = crypto.randomBytes(32).toString('hex'), csrf = crypto.randomBytes(24).toString('hex');
    sessions.set(sid, { csrf, exp: Date.now() + TTL, email });
    s.setHeader('Set-Cookie', `sid=${sid}; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=1800${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
    log(email, 'login', q.ip); s.json({ csrf });
  });
  r.post('/api/logout', auth, (q, s) => {
    sessions.delete(cookie(q).sid);
    log(q.se.email, 'logout', q.ip);
    s.setHeader('Set-Cookie', `sid=; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=0${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
    s.sendStatus(204);
  });
  r.get('/api/stats', auth, (q, s) => {
    const socks = [...st.io.sockets.sockets.values()], c = {};
    socks.forEach(x => c[x.country] = (c[x.country] || 0) + 1);
    s.json({ online: socks.length, waiting: st.queue.length, activeChats: socks.filter(x => x.peer).length / 2, countries: c, reports: st.reports.length, blocked: st.blocked.size });
  });
  r.get('/api/reports', auth, (q, s) => s.json(st.reports.slice().reverse().map(({ log, ...x }) => ({ ...x, n: (log || []).length }))));
  r.get('/api/reports/:id', auth, (q, s) => { const x = st.reports.find(y => y.id == q.params.id); if (!x) return s.sendStatus(404); log(q.se.email, 'view_chat#' + x.id, q.ip); s.json(x); });
  r.delete('/api/reports/:id/log', auth, (q, s) => { const x = st.reports.find(y => y.id == q.params.id); if (!x) return s.sendStatus(404); x.log = []; log(q.se.email, 'delete_chat#' + x.id, q.ip); s.sendStatus(204); });
  r.post('/api/reports/:id', auth, (q, s) => {
    const rep = st.reports.find(x => x.id == q.params.id); if (!rep) return s.sendStatus(404);
    if (q.body.action === 'ban') { st.blocked.set(rep.device, q.body.hours ? Date.now() + q.body.hours * 36e5 : 0); rep.status = 'banned'; }
    else if (q.body.action === 'dismiss') rep.status = 'dismissed'; else return s.sendStatus(400);
    log(q.se.email, `report#${rep.id}:${rep.status}`, q.ip); s.json(rep);
  });
  r.get('/api/blocklist', auth, (q, s) => s.json([...st.blocked].map(([k, e]) => ({ key: k, expires: e }))));
  r.post('/api/blocklist', auth, (q, s) => { const { key, hours } = q.body || {}; if (typeof key !== 'string' || !key) return s.sendStatus(400);
    st.blocked.set(key.slice(0, 64), hours ? Date.now() + hours * 36e5 : 0); log(q.se.email, 'block:' + key, q.ip); s.sendStatus(204); });
  r.delete('/api/blocklist/:key', auth, (q, s) => { st.blocked.delete(q.params.key); log(q.se.email, 'unblock:' + q.params.key, q.ip); s.sendStatus(204); });
  r.get('/api/audit', auth, (q, s) => s.json(audit.slice().reverse().slice(0, 500)));
  r.get('/api/export', auth, (q, s) => { const rows = q.query.type === 'blocklist' ? [...st.blocked].map(([k, e]) => ({ key: k, expires: e })) : st.reports.map(({ log, ...x }) => ({ ...x, messages: (log || []).length }));
    if (q.query.format === 'json') return s.json(rows);
    const cols = rows[0] ? Object.keys(rows[0]) : []; s.type('text/csv').send([cols.join(','), ...rows.map(x => cols.map(c => JSON.stringify(x[c] ?? '')).join(','))].join('\n')); });
  r.get('/api/settings', auth, (q, s) => s.json(st.settings));
  r.put('/api/settings', auth, (q, s) => { const b = q.body || {}, S = st.settings;
    S.maintenance = !!b.maintenance; S.msg = String(b.msg || '').slice(0, 300);
    ['tt', 'rps', 'wg'].forEach(k => S.games[k] = !b.games || b.games[k] !== false);
    S.words = (Array.isArray(b.words) ? b.words : []).map(w => String(w).trim().slice(0, 40)).filter(Boolean).slice(0, 500);
    log(q.se.email, 'settings_updated', q.ip); s.json(S); });
  r.get('/', (q, s) => s.sendFile(path.join(__dirname, 'page', 'index.html')));
  app.use('/admin', r);
};
