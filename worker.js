const enc = new TextEncoder();
const b64u = (buf) => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const readPart = (s) => JSON.parse(new TextDecoder().decode(unb64u(s)));
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers } });
const fail = (error, status) => json({ error }, status);

// DATA_KEY (Cloudflare secret) se do alag keys: ek encryption, ek session sign
async function derive(env, info, algorithm, usages) {
  const base = await crypto.subtle.importKey('raw', enc.encode(env.DATA_KEY), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode('erenhq-2fa'), info: enc.encode(info) }, base, algorithm, false, usages);
}
const macKey = (env) => derive(env, 'session', { name: 'HMAC', hash: 'SHA-256', length: 256 }, ['sign', 'verify']);
const aesKey = (env) => derive(env, 'data', { name: 'AES-GCM', length: 256 }, ['encrypt', 'decrypt']);

async function verifyGoogle(token, env) {
  const [h, p, s] = String(token).split('.');
  const header = readPart(h);
  const { keys } = await (await fetch('https://www.googleapis.com/oauth2/v3/certs', { cf: { cacheTtl: 3600, cacheEverything: true } })).json();
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk || header.alg !== 'RS256') throw new Error('bad token');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, unb64u(s), enc.encode(`${h}.${p}`)))) throw new Error('bad signature');
  const claims = readPart(p);
  if (claims.aud !== env.GOOGLE_CLIENT_ID) throw new Error('bad audience');
  if (!['accounts.google.com', 'https://accounts.google.com'].includes(claims.iss)) throw new Error('bad issuer');
  if (!(claims.exp * 1000 > Date.now())) throw new Error('expired');
  return claims;
}

async function session(request, env) {
  const value = (request.headers.get('cookie') || '').match(/(?:^|;\s*)__Host-s=([^;]+)/)?.[1];
  if (!value) return null;
  try {
    const [body, sig] = value.split('.');
    if (!(await crypto.subtle.verify('HMAC', await macKey(env), unb64u(sig), enc.encode(body)))) return null;
    const data = readPart(body);
    return data.exp > Date.now() ? data : null;
  } catch { return null; }
}
const cookie = (value, age) => `__Host-s=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
    if (!env.DATA_KEY || env.DATA_KEY.length < 32) return fail('Cloudflare mein DATA_KEY secret (32+ akshar) add karo', 500);
    if (request.method !== 'GET' && request.headers.get('origin') !== url.origin) return fail('Not allowed', 403);
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS keys (id TEXT PRIMARY KEY, user TEXT NOT NULL, iv TEXT NOT NULL, data TEXT NOT NULL, created INTEGER NOT NULL)').run();

    if (url.pathname === '/api/login' && request.method === 'POST') {
      let claims;
      try { claims = await verifyGoogle((await request.json()).credential, env); }
      catch { return fail('Google login fail hua', 401); }
      const age = 7 * 24 * 3600;
      const body = b64u(enc.encode(JSON.stringify({ sub: claims.sub, email: claims.email, exp: Date.now() + age * 1000 })));
      const sig = b64u(await crypto.subtle.sign('HMAC', await macKey(env), enc.encode(body)));
      return json({ email: claims.email }, 200, { 'set-cookie': cookie(`${body}.${sig}`, age) });
    }
    if (url.pathname === '/api/logout' && request.method === 'POST') return json({ ok: true }, 200, { 'set-cookie': cookie('', 0) });

    const user = await session(request, env);
    if (!user) return fail('Login karo', 401);

    if (url.pathname === '/api/keys' && request.method === 'GET') {
      const { results } = await env.DB.prepare('SELECT id, iv, data FROM keys WHERE user = ? ORDER BY created').bind(user.sub).all();
      const key = await aesKey(env);
      const keys = [];
      for (const row of results) {
        const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(row.iv), additionalData: enc.encode(user.sub) }, key, unb64u(row.data));
        keys.push({ id: row.id, ...JSON.parse(new TextDecoder().decode(plain)) });
      }
      return json({ email: user.email, keys });
    }
    if (url.pathname === '/api/keys' && request.method === 'POST') {
      const input = await request.json().catch(() => ({}));
      const item = {
        name: String(input.name || '').trim().slice(0, 80) || 'Account',
        secret: String(input.secret || '').replace(/[\s-]/g, '').toUpperCase().replace(/=+$/, ''),
        digits: [6, 7, 8].includes(input.digits) ? input.digits : 6,
        period: Number.isInteger(input.period) && input.period >= 5 && input.period <= 300 ? input.period : 30,
        algorithm: ['SHA1', 'SHA256', 'SHA512'].includes(input.algorithm) ? input.algorithm : 'SHA1',
      };
      if (!/^[A-Z2-7]{2,256}$/.test(item.secret)) return fail('Secret key galat hai', 400);
      const { n } = await env.DB.prepare('SELECT COUNT(*) AS n FROM keys WHERE user = ?').bind(user.sub).first();
      if (n >= 100) return fail('100 keys ki limit poori ho gayi', 400);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(user.sub) }, await aesKey(env), enc.encode(JSON.stringify(item)));
      await env.DB.prepare('INSERT INTO keys (id, user, iv, data, created) VALUES (?, ?, ?, ?, ?)').bind(crypto.randomUUID(), user.sub, b64u(iv), b64u(data), Date.now()).run();
      return json({ ok: true });
    }
    if (url.pathname.startsWith('/api/keys/') && request.method === 'DELETE') {
      await env.DB.prepare('DELETE FROM keys WHERE id = ? AND user = ?').bind(url.pathname.slice(10), user.sub).run();
      return json({ ok: true });
    }
    return fail('Not found', 404);
  },
};
