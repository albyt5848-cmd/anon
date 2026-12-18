// AnonChat server: matching + ciphertext relay. Messages are never stored. Only a report carries the reporter's chat to the admin.
const fs = require('fs'), path = require('path'), ROOT = path.join(__dirname, '..');
try { fs.readFileSync(path.join(ROOT, '.env'), 'utf8').split('\n').forEach(l => { const i = l.indexOf('='); if (i > 0 && l[0] !== '#') process.env[l.slice(0, i).trim()] ??= l.slice(i + 1).trim(); }); } catch {}
const express = require('express'), http = require('http'), crypto = require('crypto'), { Server } = require('socket.io');
const { ipOf, countryOf } = require('./geo'), DB = require('./store');
const app = express(), srv = http.createServer(app), io = new Server(srv, { maxHttpBufferSize: 1e6 });
app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY === '1' ? 1 : false);
app.use((q, s, n) => {
  s.set({
    'Content-Security-Policy': "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data: https://flagcdn.com",
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  });
  if (process.env.NODE_ENV === 'production') s.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  n();
});
app.use(express.static(path.join(ROOT, 'client')));
const LOGOS = ['png', 'webp', 'jpg', 'jpeg', 'gif', 'svg'];   // /logo serves client/logo.<ext> (first one found) -> swap the logo by dropping a file
app.get('/logo', (q, s) => { const f = LOGOS.map(e => path.join(ROOT, 'client', 'logo.' + e)).find(fs.existsSync); if (!f) return s.sendStatus(404); s.set('Cache-Control', 'no-cache').sendFile(f); });
app.get('/api/config', (q, s) => s.json({ maintenance: SET.maintenance, msg: SET.msg, games: SET.games, words: SET.words }));
app.get('/health', (q, s) => s.json({ ok: true, online: io.engine.clientsCount }));
const base = q => q.protocol + '://' + String(q.get('host')).replace(/[^a-z0-9.:-]/gi, '');
app.get('/robots.txt', (q, s) => s.type('text').send('User-agent: *\nDisallow: /admin\nSitemap: ' + base(q) + '/sitemap.xml\n'));
app.get('/sitemap.xml', (q, s) => s.type('xml').send('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>' + base(q) + '/</loc></url><url><loc>' + base(q) + '/pages/legal.html</loc></url></urlset>'));

const REGIONS = {
  arab: 'DZ BH KM DJ EG IQ JO KW LB LY MR MA OM PS QA SA SO SD SY TN AE YE'.split(' '),
  europe: 'AD AL AT BA BE BG BY CH CY CZ DE DK EE ES FI FR GB GR HR HU IE IS IT LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI SK SM TR UA VA'.split(' ')
};
const regionOf = c => Object.keys(REGIONS).find(r => REGIONS[r].includes(c)) || 'world';
const REASONS = ['harass', 'sexual', 'spam', 'minor'];
const blocked = new Map(), noRematch = new Set(), queue = [], reports = [], audit = [];
DB.load(blocked, reports, audit, noRematch); const SET = DB.settings;
const isBlocked = k => { const e = blocked.get(k); if (e === undefined) return false; if (e && e < Date.now()) { blocked.delete(k); return false; } return true; };
const pairKey = (a, b) => [a, b].sort().join('|');

function leave(s) {
  const i = queue.indexOf(s); if (i >= 0) queue.splice(i, 1);
  if (s.peer) { const p = s.peer; p.peer = null; p.session = null; s.peer = null; p.emit('peer-left'); }
  s.session = null;
}
function match(s) {
  leave(s);
  const pool = queue.filter(o => o !== s && !o.disconnected && !noRematch.has(pairKey(s.device, o.device)));
  const other = pool.find(o => o.region === s.region) || pool[0];   // same region first, then anyone
  if (!other) return queue.push(s);
  queue.splice(queue.indexOf(other), 1); s.peer = other; other.peer = s;
  s.session = other.session = crypto.randomUUID();
  s.emit('matched', { country: other.country, session: s.session });
  other.emit('matched', { country: s.country, session: s.session }); }

io.on('connection', s => {
  s.country = 'XX'; s.region = 'world'; s.hits = []; s.reports = 0;
  const ip = ipOf(s);
  const rate = () => { const t = Date.now(); s.hits = s.hits.filter(h => t - h < 10000); s.hits.push(t); return s.hits.length > 60; };
  io.emit('online', io.engine.clientsCount);
  s.on('hello', async d => {
    if (s.device) return;
    const device = String(d || '').toLowerCase();
    if (!/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/.test(device)) return s.disconnect(true);
    s.device = device;
    if (isBlocked(s.device) || isBlocked(ip)) { s.emit('banned'); return s.disconnect(true); }
    s.geoP = countryOf(s).then(c => { s.country = c; s.region = regionOf(c); }); await s.geoP;
    s.emit('me', { country: s.country }); });
  s.on('next', async () => { if (!s.device || rate()) return; if (SET.maintenance) return s.emit('maint', { msg: SET.msg }); await s.geoP; if (!s.disconnected) match(s); });
  s.on('relay', m => {
    if (s.peer && s.session && m && m.session === s.session && !rate() && ['key', 'msg', 'typing', 'away', 'back', 'react', 'game'].includes(m.t))
      s.peer.emit('relay', { t: m.t, d: typeof m.d === 'string' ? m.d.slice(0, 20000) : m.d, session: s.session });
  });
  s.on('report', p => {
    if (!s.device || rate()) return;
    const peer = s.peer, reason = p && p.r; if (!peer || !REASONS.includes(reason)) return;
    // The reporter's browser sends the chat it already decrypted; the server cannot read chats by itself.
    const log = (Array.isArray(p.log) ? p.log : []).slice(-200).map(m => ({ w: m && m.w ? 1 : 0, v: String((m && m.v) || '').slice(0, 2000), t: +(m && m.t) || 0 })).filter(m => m.v);
    reports.push({ id: (reports.length ? reports[reports.length - 1].id : 0) + 1, reason, device: peer.device, by: s.device, country: peer.country, ts: Date.now(), status: 'new', log });
    noRematch.add(pairKey(s.device, peer.device));
    if (++peer.reports >= 3) blocked.set(peer.device, Date.now() + 864e5);   // timed 24h ban after 3 reports
    DB.save(); match(s); });
  s.on('disconnect', () => { leave(s); io.emit('online', io.engine.clientsCount); });
});
require('../admin/routes')(app, { blocked, reports, io, queue, audit, settings: SET, save: DB.save });
srv.listen(process.env.PORT || 3000, () => console.log('AnonChat on http://localhost:' + (process.env.PORT || 3000)));
