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
const arr = x => Array.isArray(x) ? x : Object.values(x || {});
const DEF_RES = { success: 'Key verified', invalid: 'USER OR GAME NOT REGISTERED', expired: 'EXPIRED KEY', revoked: 'USER BLOCKED', deviceLimit: 'MAX DEVICE REACHED', deviceRequired: 'Bad Parameter', maintenance: 'Service under maintenance' };
const DEF_TPL = { success: { status: true, data: { real: '{real}', token: '{token}', modname: '{modname}', mod_status: '{mod_status}', credit: '{credit}', ESP: '{f_ESP}', Item: '{f_Item}', AIM: '{f_AIM}', SilentAim: '{f_SilentAim}', BulletTrack: '{f_BulletTrack}', Floating: '{f_Floating}', Memory: '{f_Memory}', Setting: '{f_Setting}', expired_date: '{expired_date}', EXP: '{EXP}', exdate: '{exdate}', device: '{device}', rng: '{rng}' } }, fail: { status: false, reason: '{error}' } };
const DEF_SDK = { path: 'max', maintenance: false, panelName: 'MAX SDK', maintenanceMessage: 'Servers are currently undergoing maintenance. Please try again later.', successMessage: 'Server is online', notifyEnabled: 1, notificationTitle: 'System Note', notificationMessage: 'Welcome to Pro version!', iconType: 'event', feature1: 1, feature2: 1, toggleExpiry: 1 };

async function load(env) {
  let d = await env.DB.get('db', 'json');
  if (!d) {
    const salt = uid();
    d = { users: [{ id: uid(), username: env.ADMIN_USER || 'admin', salt, hash: await pbk(env.ADMIN_PASS, salt), role: 'owner', sv: 0, created: Date.now() }], keys: [], logs: [], settings: {} };
    await env.DB.put('db', JSON.stringify(d));
  }
  d.keys = arr(d.keys); d.logs = arr(d.logs); d.blacklist = arr(d.blacklist); d.users = arr(d.users);
  d.keys.forEach(k => k.used = arr(k.used));
  const s = d.settings = Object.assign({ apiPath: 'sexycon', keyPrefix: 'MAX', maintenance: false, failStatus: 200 }, d.settings || {});
  s.loader = Object.assign({ modname: 'MAX-LOADER', mod_status: 'Safe', credit: 'MAX' }, s.loader); s.features = s.features || {};
  s.res = Object.assign({}, DEF_RES, s.res || s.responses); s.templates = Object.assign({}, DEF_TPL, s.templates);
  d.sdk = d.sdk || {}; d.sdk.settings = Object.assign({}, DEF_SDK, d.sdk.settings); d.sdk.keys = arr(d.sdk.keys); d.sdk.logs = arr(d.sdk.logs);
  d.sdk.keys.forEach(k => { k.devices = arr(k.devices); k.apps = arr(k.apps); });
  return d;
}
const save = (env, d) => env.DB.put('db', JSON.stringify(d));
const isBlocked = (db, dev, ip) => db.blacklist.some(b => (b.type === 'device' && dev && b.value === dev) || (b.type === 'ip' && ip && b.value === ip));
const sqlDate = t => t ? new Date(t).toISOString().slice(0, 19).replace('T', ' ') : '';

function render(tpl, ctx) {
  let o = tpl; if (typeof tpl === 'string') try { o = JSON.parse(tpl); } catch { return ctx.ok ? { ok: true } : { ok: false, error: ctx.error }; }
  const w = v => {
    if (typeof v === 'string') { const m = v.match(/^\{(\w+)\}$/); if (m) return m[1] in ctx ? ctx[m[1]] : v; return v.replace(/\{(\w+)\}/g, (a, n) => n in ctx && ctx[n] !== null ? String(ctx[n]) : a); }
    if (Array.isArray(v)) return v.map(w); if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, w(x)])); return v;
  };
  return w(o);
}
async function evaluate(db, key, device, commit, game = 'game', ip = '') {
  const S = db.settings, R = S.res, now = Date.now(); key = String(key ?? '').trim(); device = String(device ?? '').trim();
  const k = db.keys.find(x => x.key === key), iso = k ? (k.expiresAt ? new Date(k.expiresAt).toISOString() : '2099-12-31T23:59:59.000Z') : null;
  let err;
  if (S.maintenance) err = R.maintenance; else if (isBlocked(db, device, ip)) err = R.revoked; else if (!k) err = R.invalid; else if (k.revoked) err = R.revoked;
  else if (k.expiresAt && k.expiresAt < now) err = R.expired; else if (!device) err = R.deviceRequired; else if (!k.used.includes(device) && k.used.length >= k.devices) err = R.deviceLimit;
  const real = `${String(game || 'game').trim()}-${key}-${device}-Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E`;
  const ctx = { key, device_id: device, real, expiresAt: k ? k.expiresAt || null : null, devices: k ? k.devices : null, EXP: iso, exdate: iso, expDate: iso, expired_date: k && k.expiresAt ? iso : null, device: k ? k.devices : null, rng: Math.floor(now / 1000), ...S.loader };
  FEAT.forEach(f => ctx['f_' + f] = S.features[f] === false ? 'off' : 'on');
  if (err) { Object.assign(ctx, { ok: false, status: 'error', error: err, message: err }); return { ok: false, err, body: render(S.templates.fail, ctx) }; }
  const had = k.used.includes(device); if (commit && !had) k.used.push(device);
  Object.assign(ctx, { ok: true, status: 'success', message: R.success, error: null, token: await md5(real), used: k.used.length + (!commit && !had ? 1 : 0) });
  return { ok: true, body: render(S.templates.success, ctx) };
}

function sdkConnect(db, p, commit, ip) {
  const err = (message, logMsg) => ({ ok: false, category: 'warning', logMsg, body: { status: 'error', message } }), S = db.sdk.settings;
  if (S.maintenance) return { ok: false, skipLog: true, body: { status: 'error', server_mode: 'maintenance', message: S.maintenanceMessage } };
  const key = String(p.user_key || '').trim(), pkg = String(p.package_name || '').trim(), name = String(p.app_name || '').trim(), dev = String(p.device_id || '').trim();
  if (!key || !pkg || !name || !dev) return err('Missing required connection parameters.');
  if (isBlocked(db, dev, ip)) return err('This license has been restricted by the administrator.', 'Blocked: blacklisted device or IP');
  const k = db.sdk.keys.find(x => x.key === key); if (!k) return err('License Key not found or invalid.', 'Invalid key attempt');
  const now = Date.now();
  if (k.banned) return err('This license has been restricted by the administrator.');
  if (k.expiresAt && k.expiresAt < now) return err('License has expired.');
  const had = k.devices.find(d => d.id === dev);
  if (!had && k.deviceLimit != 999 && k.devices.length >= k.deviceLimit) return err('Hardware limit reached for this license.');
  let lock = null;
  if (k.packageMode === 'single') { if (!k.allowedPackage || k.allowedPackage === 'ALL') lock = pkg; else if (k.allowedPackage !== pkg) return err('License is strictly bound to a different application package.'); }
  else if (!k.apps.some(a => a.pkg === pkg) && k.packageLimit != 999 && new Set(k.apps.filter(a => a.pkg !== pkg).map(a => a.pkg)).size >= k.packageLimit) return err('Maximum package limit reached for this multi-license.');
  const app = k.apps.find(a => a.pkg === pkg && a.name === name);
  if (app && app.status === 'Banned') return err('Application node restricted by administrator.');
  if (k.apps.some(a => a.pkg === pkg && a.status === 'Banned')) return err('Package cluster restricted by administrator.');
  if (!app && k.appLimit != 999 && new Set(k.apps.filter(a => a.pkg === pkg).map(a => a.name)).size >= k.appLimit) return err('Application limit per package reached.');
  if (commit) {
    if (had) had.last = now; else k.devices.push({ id: dev, last: now });
    if (lock) k.allowedPackage = lock; if (!app) k.apps.push({ pkg, name, status: 'Active' });
    if (!k.activatedAt) { k.activatedAt = now; k.expiresAt = k.durationHours > 0 ? now + k.durationHours * 36e5 : null; }
  }
  const exp = k.activatedAt ? k.expiresAt : (k.durationHours > 0 ? now + k.durationHours * 36e5 : null);
  return { ok: true, category: 'success', logMsg: 'Connection Established', body: { status: 'success', server_mode: 'online', expiry: sqlDate(exp), toggle_expiry: S.toggleExpiry, feature1: S.feature1, feature2: S.feature2, message: S.successMessage, server_notification: { enabled: S.notifyEnabled, title: S.notificationTitle, message: S.notificationMessage, iconType: S.iconType } } };
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url), p = u.pathname, m = req.method;
    if (p === '/health') return J({ ok: true, time: new Date().toISOString(), storage: 'cloudflare-kv' });
    const isApi = p.startsWith('/api/');
    if (!isApi && p.split('/').length > 2 && !p.startsWith('/assets')) return env.ASSETS.fetch(req);
    if (!env.JWT_SECRET || !env.ADMIN_PASS) return J({ error: 'Set JWT_SECRET and ADMIN_PASS secrets' }, 500);
    const db = await load(env);
    let body = {}; if (m === 'POST') { const tx = await req.text(); try { body = JSON.parse(tx) || {}; } catch { body = Object.fromEntries(new URLSearchParams(tx)); } }
    const ip = req.headers.get('cf-connecting-ip') || '';

    if (m === 'POST' && p === '/' + db.settings.apiPath) {           // public license check
      const dev = body.serial ?? body.device ?? '', r = await evaluate(db, body.user_key ?? body.key, dev, true, body.game || 'game', ip);
      db.logs.push({ t: Date.now(), key: String(body.user_key ?? body.key ?? '').slice(0, 40), device: String(dev).slice(0, 60), ok: r.ok, error: r.err || '' });
      db.logs = db.logs.slice(-300); await save(env, db); return J(r.body, r.ok ? 200 : (+db.settings.failStatus || 200));
    }
    const seg = p.split('/').filter(Boolean);
    if (seg[0] && seg[0].toLowerCase() === db.sdk.settings.path && ['GET', 'POST', 'OPTIONS'].includes(m)) {   // SDK server
      const C = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'POST, GET, OPTIONS', 'access-control-allow-headers': 'Content-Type, Authorization, X-Requested-With' };
      if (m === 'OPTIONS') return new Response(null, { status: 200, headers: C });
      const pr = { ...Object.fromEntries(u.searchParams), ...body };
      if (m === 'GET' && !pr.user_key && (req.headers.get('accept') || '').includes('text/html')) return env.ASSETS.fetch(new Request(new URL('/sdk-info', u), req));
      const r = seg[1] && seg[1].toUpperCase() !== 'MAIN' ? { ok: false, skipLog: true, body: { status: 'error', message: 'Tenant configuration not found.' } } : sdkConnect(db, pr, true, ip);
      if (!r.skipLog) { db.sdk.logs.push({ t: Date.now(), tenant: 'MAIN', type: 'api', category: r.category, message: r.logMsg || r.body.message, key: String(pr.user_key || '').slice(0, 100), ip }); db.sdk.logs = db.sdk.logs.slice(-800); await save(env, db); }
      return new Response(JSON.stringify(r.body, null, 4), { headers: { 'content-type': 'application/json', ...C } });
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

    if (p === '/api/me') return J({ user: { username: me.username, role: me.role }, settings: db.settings, sdk: db.sdk.settings });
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
    if (p === '/api/check' && m === 'POST') { const r = await evaluate(db, body.key, body.device, false, 'game', ''); return J(r.body); }
    if (p === '/api/dashboard') {
      const now = Date.now(), K = db.keys, L = db.logs, l24 = L.filter(l => now - l.t < 864e5);
      const bucket = (ts, unit, n) => { const o = Array(n).fill(0); ts.forEach(t => { const i = Math.floor((now - t) / unit); if (i >= 0 && i < n) o[n - 1 - i]++; }); return o; };
      const revoked = K.filter(k => k.revoked).length, expired = K.filter(k => !k.revoked && k.expiresAt && k.expiresAt < now).length;
      return J({ stats: { total: K.length, active: K.length - revoked - expired, expired, revoked, devices: K.reduce((a, k) => a + k.used.length, 0), checks: l24.length, fails: l24.filter(l => !l.ok).length },
        created: bucket(K.map(k => k.created), 864e5, 7), okH: bucket(l24.filter(l => l.ok).map(l => l.t), 36e5, 24), failH: bucket(l24.filter(l => !l.ok).map(l => l.t), 36e5, 24), recent: L.slice(-10).reverse() });
    }
    if (p === '/api/sdk/keys' && m === 'GET') return J({ keys: db.sdk.keys.slice().reverse() });
    if (p === '/api/sdk/keys/gen' && m === 'POST') {
      const b = body, ci = (v, lo, hi, d) => Math.min(hi, Math.max(lo, parseInt(v) || d)), master = b.master === true, made = [], D = db.sdk;
      const hours = master ? 0 : Math.max(0, parseFloat(b.durationHours) || 0), pm = master || b.packageMode !== 'multi' ? 'single' : 'multi';
      if (b.mode === 'custom') { const k = String(b.key || '').trim(); if (!/^[A-Za-z0-9_-]{4,64}$/.test(k)) return J({ error: 'Custom key: 4-64 letters, numbers, - or _' }, 400); if (D.keys.some(x => x.key === k)) return J({ error: 'Key already exists' }, 400); made.push(k); }
      else { const pre = String(b.prefix || 'MAX').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 10) || 'KEY'; for (let n = ci(b.qty, 1, 50, 1); made.length < n;) { const k = pre + rnd(14); if (!D.keys.some(x => x.key === k) && !made.includes(k)) made.push(k); } }
      made.forEach(key => D.keys.push({ id: uid(), tenant: 'MAIN', key, durationHours: hours, expiresAt: null, activatedAt: null, deviceLimit: master ? 999 : ci(b.deviceLimit, 1, 999, 1), packageMode: master ? 'multi' : pm, packageLimit: master ? 999 : pm === 'single' ? 1 : ci(b.packageLimit, 1, 999, 5), appLimit: master ? 999 : ci(b.appLimit, 1, 999, 5), allowedPackage: 'ALL', devices: [], apps: [], banned: false, master, note: String(b.note || '').slice(0, 80), by: me.username, created: Date.now() }));
      await save(env, db); return J({ keys: made });
    }
    const sk = p.match(/^\/api\/sdk\/keys\/(\w+)$/);
    if (sk && m === 'POST') {
      const i = db.sdk.keys.findIndex(k => k.id === sk[1]); if (i < 0) return J({ error: 'Not found' }, 404); const k = db.sdk.keys[i];
      if (body.action === 'delete') db.sdk.keys.splice(i, 1); else if (body.action === 'ban') k.banned = true; else if (body.action === 'unban') k.banned = false;
      else if (body.action === 'reset') { k.devices = []; k.apps = []; if (k.packageMode === 'single') k.allowedPackage = 'ALL'; } else return J({ error: 'Bad action' }, 400);
      await save(env, db); return J({ ok: true });
    }
    if (p === '/api/sdk/logs') return J({ logs: db.sdk.logs.slice(-200).reverse() });
    if (p === '/api/settings' && m === 'POST') {
      const S = db.settings, b = body; ['apiPath', 'keyPrefix', 'failStatus'].forEach(f => b[f] !== undefined && (S[f] = f === 'failStatus' ? +b[f] || 200 : String(b[f]).replace(/[^\w-]/g, ''))); if (b.maintenance !== undefined) S.maintenance = !!b.maintenance;
      if (b.loader) Object.assign(S.loader, b.loader); if (b.features) Object.assign(S.features, b.features); if (b.res) Object.assign(S.res, b.res);
      if (b.sdk) { const x = db.sdk.settings; Object.assign(x, b.sdk); x.path = String(x.path || 'max').replace(/[^\w-]/g, '').toLowerCase() || 'max'; }
      await save(env, db); return J({ ok: true, settings: db.settings, sdk: db.sdk.settings });
    }
    if (p === '/api/export') { const d = JSON.parse(JSON.stringify(db)); d.users.forEach(x => { delete x.hash; delete x.salt; }); return J(d, 200, { 'content-disposition': 'attachment; filename=backup.json' }); }
    if (p === '/api/import' && m === 'POST') {            // accepts a backup exported from the OLD panel (or this one)
      const o = body.data || body, n = { keys: 0, sdk: 0 };
      arr(o.keys).forEach(k => { if (k && k.key && !db.keys.some(x => x.key === k.key)) { db.keys.push({ ...k, id: k.id || uid(), used: arr(k.used) }); n.keys++; } });
      arr(o.sdk && o.sdk.keys).forEach(k => { if (k && k.key && !db.sdk.keys.some(x => x.key === k.key)) { db.sdk.keys.push({ ...k, id: k.id || uid(), tenant: 'MAIN', devices: arr(k.devices), apps: arr(k.apps) }); n.sdk++; } });
      if (o.settings) { const q = o.settings; for (const f of ['apiPath', 'keyPrefix', 'failStatus']) if (q[f] != null) db.settings[f] = q[f]; for (const f of ['loader', 'features', 'templates']) if (q[f]) db.settings[f] = Object.assign(db.settings[f] || {}, q[f]); if (q.responses || q.res) Object.assign(db.settings.res, q.responses || q.res); }
      if (o.sdk && o.sdk.settings) { const { tgBotToken, tgSecret, ...rest } = o.sdk.settings; Object.assign(db.sdk.settings, rest); }
      arr(o.blacklist).forEach(b => b && b.value && db.blacklist.push(b));
      await save(env, db); return J({ ok: true, imported: n });
    }
    return J({ error: 'Not found' }, 404);
  }
};
