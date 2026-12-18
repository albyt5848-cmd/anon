// File store for admin data (reports, blocklist, audit, settings). Report chats are deleted after 30 days.
const fs = require('fs'), path = require('path');
const F = process.env.DATA_FILE || path.join(__dirname, '..', 'data', 'data.json'); let B, R, A, N, t, writeQueue = Promise.resolve();
const settings = exports.settings = { maintenance: false, msg: '', games: { tt: true, rps: true, wg: true }, words: [] };
const purge = () => {
  const lim = Date.now() - 30 * 864e5;
  R.forEach(x => { if (x.ts < lim && x.log && x.log.length) x.log = []; });
  if (N) for (const x of R) if (x.ts < lim && x.by && x.device) N.delete([x.by, x.device].sort().join('|'));
};
exports.load = (b, r, a, n = new Set()) => { B = b; R = r; A = a; N = n; fs.mkdirSync(path.dirname(F), { recursive: true });
  let d;
  try { d = JSON.parse(fs.readFileSync(F, 'utf8')); }
  catch (e) { if (e.code !== 'ENOENT') throw new Error(`Cannot read persisted AnonChat data at ${F}: ${e.message}`); }
  if (d) {
    (d.blocked || []).forEach(([k, e]) => b.set(k, e));
    r.push(...(d.reports || [])); a.push(...(d.audit || []));
    (d.noRematch || []).forEach(x => n.add(x));
    r.forEach(x => { if (x.by && x.device) n.add([x.by, x.device].sort().join('|')); });
    Object.assign(settings, d.settings || {});
    settings.games = { tt: true, rps: true, wg: true, ...settings.games };
  }
  purge(); setInterval(() => { purge(); exports.save(); }, 36e5).unref(); };
exports.save = () => {
  clearTimeout(t);
  t = setTimeout(() => {
    const tmp = `${F}.${process.pid}.${Date.now()}.tmp`;
    const data = JSON.stringify({ blocked: [...B], reports: R, audit: A, noRematch: [...N], settings });
    writeQueue = writeQueue.then(async () => {
      try {
        await fs.promises.writeFile(tmp, data, { mode: 0o600 });
        await fs.promises.rename(tmp, F);
        await fs.promises.chmod(F, 0o600);
      } catch (e) {
        await fs.promises.unlink(tmp).catch(() => {});
        console.error(`Cannot persist AnonChat data: ${e.message}`);
      }
    });
  }, 400);
};
