// Country from IP. The IP is used ONLY to find the country and is never sent to other users.
const cache = new Map();
const ipOf = s => {
  const h = s.handshake.headers;
  const forwarded = process.env.TRUST_PROXY === '1' ? h['cf-connecting-ip'] || (h['x-forwarded-for'] || '').split(',')[0].trim() : '';
  return String(forwarded || s.handshake.address || '').replace('::ffff:', '');
};
const isPrivate = ip => !ip || ip === '::1' || /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(ip);
const PROVIDERS = [
  ip => ['https://ipapi.co/' + (ip ? ip + '/' : '') + 'country/', t => t],
  ip => ['https://api.country.is/' + ip, t => JSON.parse(t).country],
  ip => ['https://ipwho.is/' + ip, t => JSON.parse(t).country_code]];
async function lookup(ip) {
  for (const p of PROVIDERS) { try { const [u, f] = p(ip);
    const r = await fetch(u, { signal: AbortSignal.timeout(2500), headers: { 'User-Agent': 'AnonChat' } });
    const c = String(f(await r.text())).trim().toUpperCase(); if (/^[A-Z]{2}$/.test(c)) return c; } catch {} }
  return 'XX'; }
async function countryOf(s) {
  const h = s.handshake.headers;
  const hc = String(process.env.TRUST_PROXY === '1' ? h['cf-ipcountry'] || h['x-vercel-ip-country'] || h['cloudfront-viewer-country'] || '' : '').toUpperCase();
  if (/^[A-Z]{2}$/.test(hc) && hc !== 'XX' && hc !== 'T1') return hc;
  const ip = ipOf(s), key = isPrivate(ip) ? 'self' : ip, c = cache.get(key); if (c && c[1] > Date.now()) return c[0];
  const cc = await lookup(key === 'self' ? '' : ip); cache.set(key, [cc, Date.now() + (cc === 'XX' ? 6e4 : 864e5)]); return cc; } // 'self' = local dev (this server's own country)
module.exports = { ipOf, countryOf };
