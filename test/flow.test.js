const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { io } = require('socket.io-client');

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function unusedPort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => server.listen(0, '127.0.0.1', resolve).once('error', reject));
  const { port } = server.address();
  await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  return port;
}

function once(socket, event, timeout = 5000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Timed out waiting for ${event}`)), timeout);
    socket.once(event, value => { clearTimeout(timer); resolve(value); });
  });
}

test('real Socket.IO match, ciphertext relay, report review, and no-rematch', { timeout: 30000 }, async t => {
  const port = await unusedPort();
  const base = `http://127.0.0.1:${port}`;
  const dataFile = path.join(os.tmpdir(), `anon-test-${process.pid}-${Date.now()}.json`);
  const salt = crypto.randomBytes(16);
  const hash = `${salt.toString('hex')}:${crypto.scryptSync('Pw12345!', salt, 64, {
    N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024
  }).toString('hex')}`;
  let stderr = '';
  const server = spawn(process.execPath, [path.join(__dirname, '..', 'server', 'index.js')], {
    env: {
      ...process.env,
      PORT: String(port),
      TRUST_PROXY: '1',
      ADMIN_EMAIL: 't@t.t',
      ADMIN_PASSWORD_HASH: hash,
      DATA_FILE: dataFile
    },
    stdio: ['ignore', 'ignore', 'pipe']
  });
  server.stderr.setEncoding('utf8');
  server.stderr.on('data', chunk => { stderr += chunk; });
  const clients = [];
  t.after(async () => {
    clients.forEach(client => client.close());
    if (server.exitCode === null) {
      server.kill('SIGTERM');
      await new Promise(resolve => server.once('exit', resolve));
    }
    for (const file of [dataFile, `${dataFile}.${server.pid}.tmp`]) fs.rmSync(file, { force: true });
  });

  let ready = false;
  for (let i = 0; i < 50; i++) {
    if (server.exitCode !== null) break;
    try {
      const response = await fetch(`${base}/health`);
      if (response.ok) { ready = true; break; }
    } catch {}
    await sleep(100);
  }
  assert.ok(ready, `server failed to start${stderr ? `: ${stderr}` : ''}`);
  for (const route of ['/', '/logo', '/pages/legal.html', '/robots.txt', '/sitemap.xml', '/admin']) {
    assert.equal((await fetch(`${base}${route}`)).status, 200, `${route} should be served`);
  }

  const a = io(base, { reconnection: false, extraHeaders: { 'cf-ipcountry': 'EG' } });
  const b = io(base, { reconnection: false, extraHeaders: { 'cf-ipcountry': 'SA' } });
  clients.push(a, b);
  await Promise.all([once(a, 'connect'), once(b, 'connect')]);
  assert.equal((await (await fetch(`${base}/health`)).json()).online, 2);

  const meA = once(a, 'me'), meB = once(b, 'me');
  a.emit('hello', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');
  b.emit('hello', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb');
  assert.equal((await meA).country, 'EG');
  assert.equal((await meB).country, 'SA');

  const matchedA = once(a, 'matched'), matchedB = once(b, 'matched');
  a.emit('next');
  b.emit('next');
  const [matchA, matchB] = await Promise.all([matchedA, matchedB]);
  assert.equal(matchA.country, 'SA');
  assert.equal(matchB.country, 'EG');
  assert.ok(matchA.session);
  assert.equal(matchA.session, matchB.session);

  const relayed = once(b, 'relay');
  a.emit('relay', { t: 'msg', d: 'opaque-ciphertext', session: matchA.session });
  assert.deepEqual(await relayed, { t: 'msg', d: 'opaque-ciphertext', session: matchA.session });

  const peerLeft = once(b, 'peer-left');
  a.emit('report', { r: 'harass', log: [
    { w: 0, v: 'hello', t: 1 },
    { w: 1, v: 'reported message', t: 2 }
  ] });
  await peerLeft;
  await sleep(500);

  const badLogin = await fetch(`${base}/admin/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 't@t.t', password: 'wrong-password' })
  });
  assert.equal(badLogin.status, 401);
  const login = await fetch(`${base}/admin/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 't@t.t', password: 'Pw12345!' })
  });
  assert.equal(login.status, 200);
  const { csrf } = await login.json();
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const auth = { cookie, 'x-csrf': csrf };
  const reports = await (await fetch(`${base}/admin/api/reports`, { headers: auth })).json();
  assert.equal(reports.length, 1);
  assert.equal(reports[0].n, 2);
  assert.equal(reports[0].log, undefined);
  const report = await (await fetch(`${base}/admin/api/reports/${reports[0].id}`, { headers: auth })).json();
  assert.equal(report.reason, 'harass');
  assert.equal(report.log[1].v, 'reported message');
  assert.equal(report.device, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb');
  assert.equal((await fetch(`${base}/admin/api/reports/${report.id}/log`, {
    method: 'DELETE', headers: auth
  })).status, 204);
  assert.equal((await fetch(`${base}/admin/api/settings`, {
    method: 'PUT', headers: { cookie, 'Content-Type': 'application/json' }, body: '{}'
  })).status, 403);
  assert.equal((await fetch(`${base}/admin/api/logout`, { method: 'POST', headers: auth })).status, 204);

  const noRematch = once(b, 'matched', 350).then(() => true, () => false);
  b.emit('next');
  a.emit('next');
  assert.equal(await noRematch, false);

  await sleep(500);
  const stored = JSON.parse(fs.readFileSync(dataFile, 'utf8'));
  assert.equal(stored.reports[0].log.length, 0);
  assert.ok(stored.noRematch.includes('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa|bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'));
});
