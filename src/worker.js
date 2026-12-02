const enc = new TextEncoder(), dec = new TextDecoder();
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const ub64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const hmac = async (sec, d) => b64u(await crypto.subtle.sign('HMAC', await crypto.subtle.importKey('raw', enc.encode(sec), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), enc.encode(d)));
const sign = async (sec, p) => { const b = b64u(enc.encode(JSON.stringify(p))); return b + '.' + await hmac(sec, b); };
const unsign = async (sec, t) => { const [b, s] = (t || '').split('.'); if (!b || s !== await hmac(sec, b)) return null; const p = JSON.parse(dec.decode(ub64(b))); return p.exp > Date.now() ? p : null; };
const pbk = async (pw, salt) => b64u(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']), 256));
const md5 = async s => [...new Uint8Array(await crypto.subtle.digest('MD5', enc.encode(s)))].map(x => x.toString(16).padStart(2, '0')).join('');
const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', rnd = n => Array.from(crypto.getRandomValues(new Uint8Array(n)), b => A[b % A.length]).join('');
const uid = () => rnd(12).toLowerCase();
const J = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json', ...h } });
const FEAT = ['ESP', 'Item', 'AIM', 'SilentAim', 'BulletTrack', 'Floating', 'Memory', 'Setting'];

async function load(env) {
  let d = await env.DB.get('db', 'json');
  if (!d) {
    const salt = uid();
    d = { users: [{ id: uid(), username: env.ADMIN_USER || 'admin', salt, hash: await pbk(env.ADMIN_PASS, salt), role: 'owner', sv: 0, created: Date.now() }], keys: [], logs: [],
      settings: { apiPath: 'sexycon', keyPrefix: 'MAX', maintenance: false, loader: { modname: 'MAX-LOADER', mod_status: 'Safe', credit: 'MAX' },
        res: { success: 'Key verified', invalid: 'USER OR GAME NOT REGISTERED', expired: 'EXPIRED KEY', revoked: 'USER BLOCKED', deviceLimit: 'MAX DEVICE REACHED', deviceRequired: 'Bad Parameter', maintenance: 'Service under maintenance' } } };
    await env.DB.put('db', JSON.stringify(d));
  }
  return d;
}
const save = (env, d) => env.DB.put('db', JSON.stringify(d));

async function evaluate(db, key, device, commit, game = 'game') {
  const S = db.settings, R = S.res, now = Date.now(); key = String(key || '').trim(); device = String(device || '').trim();
  const k = db.keys.find(x => x.key === key), iso = k && (k.expiresAt ? new Date(k.expiresAt).toISOString() : '2099-12-31T23:59:59.000Z');
  let err;
  if (S.maintenance) err = R.maintenance; else if (!k) err = R.invalid; else if (k.revoked) err = R.revoked;
  else if (k.expiresAt && k.expiresAt < now) err = R.expired; else if (!device) err = R.deviceRequired;
  else if (!k.used.includes(device) && k.used.length >= k.devices) err = R.deviceLimit;
  if (err) return { ok: false, err, body: { status: false, reason: err } };
  if (commit && !k.used.includes(device)) k.used.push(device);
  const real = `${game}-${key}-${device}-Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E`, f = {};
  FEAT.forEach(n => f[n] = 'on');
  return { ok: true, body: { status: true, data: { real, token: await md5(real), ...S.loader, credit: S.loader.credit, ...f, expired_date: k.expiresAt ? iso : null, EXP: iso, exdate: iso, device: k.devices, rng: Math.floor(now / 1000) } } };
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url), p = u.pathname, m = req.method;
    if (p === '/health') return J({ ok: true, time: new Date().toISOString(), storage: 'cloudflare-kv' });
    const isApi = p.startsWith('/api/');
    if (!isApi && p.split('/').length > 2 && !p.startsWith('/assets')) return env.ASSETS.fetch(req);
    if (!env.JWT_SECRET || !env.ADMIN_PASS) return J({ error: 'Set JWT_SECRET and ADMIN_PASS secrets' }, 500);
    const db = await load(env);
    const body = m === 'POST' ? await req.json().catch(async () => Object.fromEntries(await req.clone().formData().catch(() => []))) : {};

    if (m === 'POST' && p === '/' + db.settings.apiPath) {           // public license check
      const dev = body.serial ?? body.device ?? '', r = await evaluate(db, body.user_key ?? body.key, dev, true, body.game || 'game');
      db.logs.push({ t: Date.now(), key: String(body.user_key ?? body.key ?? '').slice(0, 40), device: String(dev).slice(0, 60), ok: r.ok, error: r.err || '' });
      db.logs = db.logs.slice(-300); await save(env, db); return J(r.body);
    }
    if (!isApi) return env.ASSETS.fetch(req);

    const cookie = (req.headers.get('cookie') || '').match(/(?:^|; )t=([^;]+)/);
    if (p === '/api/login' && m === 'POST') {
      const x = db.users.find(v => v.username === String(body.username || '').trim());
      if (!x || x.hash !== await pbk(String(body.password || ''), x.salt)) return J({ error: 'Wrong username or password' }, 401);
      const t = await sign(env.JWT_SECRET, { id: x.id, sv: x.sv, exp: Date.now() + 7 * 864e5 });
      return J({ ok: true }, 200, { 'set-cookie': `t=${t}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800` });
    }
    if (p === '/api/logout') return J({ ok: true }, 200, { 'set-cookie': 't=; HttpOnly; Secure; Path=/; Max-Age=0' });
    const pl = cookie && await unsign(env.JWT_SECRET, cookie[1]), me = pl && db.users.find(x => x.id === pl.id && x.sv === pl.sv);
    if (!me) return J({ error: 'Login required' }, 401);

    if (p === '/api/me') return J({ user: { username: me.username, role: me.role }, settings: db.settings });
    if (p === '/api/keys' && m === 'GET') return J({ keys: db.keys.slice().reverse() });
    if (p === '/api/keys/gen' && m === 'POST') {
      const { mode = 'random', key = '', qty = 1, expValue = 1, expUnit = 'days', devices = 1, note = '' } = body;
      const mult = { hours: 36e5, days: 864e5, months: 30 * 864e5 }[expUnit], exp = mult ? Date.now() + Math.max(1, parseFloat(expValue) || 1) * mult : null, made = [];
      if (mode === 'custom') { const k = String(key).trim(); if (k.length < 4) return J({ error: 'Custom key too short' }, 400); if (db.keys.some(x => x.key === k)) return J({ error: 'Key already exists' }, 400); made.push(k); }
      else for (let n = Math.min(100, Math.max(1, parseInt(qty) || 1)); made.length < n;) { const k = `${db.settings.keyPrefix}-${rnd(4)}-${rnd(3)}`; if (!db.keys.some(x => x.key === k) && !made.includes(k)) made.push(k); }
      made.forEach(k => db.keys.push({ id: uid(), key: k, expiresAt: exp, devices: Math.max(1, parseInt(devices) || 1), used: [], by: me.username, note: String(note).slice(0, 80), created: Date.now() }));
      await save(env, db); return J({ keys: made });
    }
    const km = p.match(/^\/api\/keys\/(\w+)(?:\/(reset|revoke))?$/);
    if (km) {
      const i = db.keys.findIndex(k => k.id === km[1]); if (i < 0) return J({ error: 'Not found' }, 404);
      if (m === 'DELETE') db.keys.splice(i, 1); else if (km[2] === 'reset') db.keys[i].used = []; else if (km[2] === 'revoke') db.keys[i].revoked = !db.keys[i].revoked;
      await save(env, db); return J({ ok: true });
    }
    if (p === '/api/check' && m === 'POST') { const r = await evaluate(db, body.key, body.device, false); return J(r.body); }
    if (p === '/api/dashboard') {
      const now = Date.now(), K = db.keys, L = db.logs, l24 = L.filter(l => now - l.t < 864e5);
      const bucket = (ts, unit, n) => { const o = Array(n).fill(0); ts.forEach(t => { const i = Math.floor((now - t) / unit); if (i >= 0 && i < n) o[n - 1 - i]++; }); return o; };
      const revoked = K.filter(k => k.revoked).length, expired = K.filter(k => !k.revoked && k.expiresAt && k.expiresAt < now).length;
      return J({ stats: { total: K.length, active: K.length - revoked - expired, expired, revoked, devices: K.reduce((a, k) => a + k.used.length, 0), checks: l24.length, fails: l24.filter(l => !l.ok).length },
        created: bucket(K.map(k => k.created), 864e5, 7), okH: bucket(l24.filter(l => l.ok).map(l => l.t), 36e5, 24), failH: bucket(l24.filter(l => !l.ok).map(l => l.t), 36e5, 24), recent: L.slice(-10).reverse() });
    }
    return J({ error: 'Not found' }, 404);
  }
};
