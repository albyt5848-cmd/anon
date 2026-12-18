const test = require('node:test'), assert = require('node:assert'), { spawn } = require('node:child_process'), crypto = require('node:crypto'), path = require('node:path');
let io; try { io = require('socket.io-client').io; } catch {}
const P = 3222, B = 'http://localhost:' + P, sleep = ms => new Promise(r => setTimeout(r, ms));
test('match -> report -> admin sees the whole chat', { skip: !io, timeout: 60000 }, async () => {
  const salt = crypto.randomBytes(16), h = salt.toString('hex') + ':' + crypto.scryptSync('Pw12345!', salt, 64, { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }).toString('hex');
  const srv = spawn('node', [path.join(__dirname, '..', 'server', 'index.js')], { env: { ...process.env, PORT: P, ADMIN_EMAIL: 't@t.t', ADMIN_PASSWORD_HASH: h, DATA_FILE: '/tmp/anon-test-' + Date.now() + '.json' }, stdio: 'ignore' });
  try {
    for (let i = 0; i < 30; i++) { try { if ((await fetch(B + '/health')).ok) break; } catch {} await sleep(200); }
    const a = io(B), b = io(B); let ma, mb; a.on('matched', m => ma = m); b.on('matched', m => mb = m);
    a.emit('hello', 'dev-a'); b.emit('hello', 'dev-b'); a.emit('next'); b.emit('next');
    for (let i = 0; i < 150 && !(ma && mb); i++) await sleep(200);
    assert.ok(ma && mb, 'both users matched'); assert.match(ma.country, /^[A-Z]{2}$/);
    a.emit('report', { r: 'harass', log: [{ w: 0, v: 'hi', t: 1 }, { w: 1, v: 'bad words', t: 2 }] }); await sleep(600);
    const l = await fetch(B + '/admin/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 't@t.t', password: 'Pw12345!' }) });
    assert.equal(l.status, 200); const { csrf } = await l.json(), cookie = l.headers.get('set-cookie').split(';')[0], H = { cookie, 'x-csrf': csrf };
    const list = await (await fetch(B + '/admin/api/reports', { headers: H })).json();
    assert.equal(list.length, 1); assert.equal(list[0].n, 2); assert.equal(list[0].log, undefined);
    const rep = await (await fetch(B + '/admin/api/reports/' + list[0].id, { headers: H })).json();
    assert.equal(rep.reason, 'harass'); assert.equal(rep.log[1].v, 'bad words'); assert.equal(rep.device, 'dev-b');
    assert.equal((await fetch(B + '/admin/api/reports/' + rep.id + '/log', { method: 'DELETE', headers: H })).status, 204);
    assert.equal((await fetch(B + '/admin/api/stats')).status, 401);
    a.close(); b.close();
  } finally { srv.kill(); } });
