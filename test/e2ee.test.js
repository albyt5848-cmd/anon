const test = require('node:test'), assert = require('node:assert');
test('ECDH + AES-GCM round trip (same scheme as the browser)', async () => {
  const { subtle } = globalThis.crypto, gen = () => subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
  const [A, B] = await Promise.all([gen(), gen()]);
  const kd = (p, pub) => subtle.deriveKey({ name: 'ECDH', public: pub }, p.privateKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const [ka, kb] = await Promise.all([kd(A, B.publicKey), kd(B, A.publicKey)]), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, ka, new TextEncoder().encode('hello'));
  assert.equal(new TextDecoder().decode(await subtle.decrypt({ name: 'AES-GCM', iv }, kb, ct)), 'hello'); });
