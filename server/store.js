// File store for admin data (reports, blocklist, audit, settings). Report chats are deleted after 30 days.
const fs = require('fs'), path = require('path');
const F = process.env.DATA_FILE || path.join(__dirname, '..', 'data', 'data.json'); let B, R, A, t;
const settings = exports.settings = { maintenance: false, msg: '', games: { tt: true, rps: true, wg: true }, words: [] };
const purge = () => { const lim = Date.now() - 30 * 864e5; R.forEach(x => { if (x.ts < lim && x.log && x.log.length) x.log = []; }); };
exports.load = (b, r, a) => { B = b; R = r; A = a; fs.mkdirSync(path.dirname(F), { recursive: true });
  try { const d = JSON.parse(fs.readFileSync(F, 'utf8')); (d.blocked || []).forEach(([k, e]) => b.set(k, e)); r.push(...(d.reports || [])); a.push(...(d.audit || [])); Object.assign(settings, d.settings || {}); settings.games = { tt: true, rps: true, wg: true, ...settings.games }; } catch {}
  purge(); setInterval(() => { purge(); exports.save(); }, 36e5).unref(); };
exports.save = () => { clearTimeout(t); t = setTimeout(() => fs.writeFile(F, JSON.stringify({ blocked: [...B], reports: R, audit: A, settings }), () => {}), 400); };
