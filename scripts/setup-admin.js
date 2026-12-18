// usage: npm run setup-admin -- you@mail.com "StrongPassword"   (writes ADMIN_EMAIL + ADMIN_PASSWORD_HASH to .env)
const fs = require('fs'), path = require('path'), c = require('crypto'), F = path.join(__dirname, '..', '.env'); const [e, p] = process.argv.slice(2);
if (!e || !p) { console.log('usage: npm run setup-admin -- email password'); process.exit(1); }
const salt = c.randomBytes(16), h = salt.toString('hex') + ':' + c.scryptSync(p, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }).toString('hex');
const env = (fs.existsSync(F) ? fs.readFileSync(F, 'utf8').split('\n') : []).filter(l => l && !/^ADMIN_(EMAIL|PASSWORD_HASH)=/.test(l));
env.push('ADMIN_EMAIL=' + e, 'ADMIN_PASSWORD_HASH=' + h); fs.writeFileSync(F, env.join('\n') + '\n'); console.log('Saved to .env. Restart the server.');
