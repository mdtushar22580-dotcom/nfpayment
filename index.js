// NF Pay - Step 1 API (Cloudflare Worker + D1)
// Env: DB (D1 binding), JWT_SECRET (secret), ADMIN_EMAIL (first admin signs up with this email)

const enc = new TextEncoder();
const dec = new TextDecoder();
const now = () => Math.floor(Date.now() / 1000);

const b64u = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Client-ID, X-Secret-Key, X-Brand-Key',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
};
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', ...CORS } });
const fail = (message, status = 400) => json({ ok: false, error: message }, status);

// ---------- crypto ----------
async function hashPw(pw, saltB64) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: unb64u(saltB64), iterations: 100000 }, key, 256);
  return b64u(bits);
}
const hmacKey = (secret) =>
  crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);

async function signJwt(payload, secret) {
  const h = b64u(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const p = b64u(enc.encode(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(`${h}.${p}`));
  return `${h}.${p}.${b64u(sig)}`;
}
async function verifyJwt(token, secret) {
  try {
    const [h, p, s] = token.split('.');
    if (!s) return null;
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), unb64u(s), enc.encode(`${h}.${p}`));
    if (!ok) return null;
    const data = JSON.parse(dec.decode(unb64u(p)));
    return data.exp > now() ? data : null;
  } catch { return null; }
}
const randomB64 = (n) => b64u(crypto.getRandomValues(new Uint8Array(n)));

// ---------- helpers ----------
function normPhone(raw) {
  let d = String(raw || '').replace(/\D/g, '');
  if (d.startsWith('880')) d = d.slice(2);
  return /^01[3-9]\d{8}$/.test(d) ? d : null;
}
const publicUser = (u) => ({
  id: u.id, first_name: u.first_name, last_name: u.last_name, email: u.email,
  phone: String(u.phone || '').startsWith('g_') ? '' : u.phone, google: String(u.phone || '').startsWith('g_'), role: u.role, status: u.status, ref_code: u.ref_code, trial_used: !!u.trial_used, balance: u.balance || 0,
});
async function body(req) { try { return await req.json(); } catch { return {}; } }

async function authUser(req, env) {
  const t = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  if (!t) return null;
  const data = await verifyJwt(t, env.JWT_SECRET);
  if (!data) return null;
  const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(data.uid).first();
  return u && u.status === 'active' ? u : null;
}
// brand subdomain: stored in settings as bsub_<brandId> (no database change needed)
const RESERVED_SUB = ['www', 'api', 'admin', 'app', 'pay', 'dashboard', 'mail', 'ftp', 'nfpay', 'static', 'cdn', 'support', 'billing'];
async function brandOrigin(env, brandId, fallback) {
  const st = await getSettings(env);
  const sub = st['bsub_' + brandId], base = st.base_domain;
  return sub && base ? `https://${sub}.${base}` : fallback;
}
async function getSettings(env) {
  const { results } = await env.DB.prepare('SELECT key, value FROM settings').all();
  return Object.fromEntries(results.map((r) => [r.key, r.value]));
}
function activeSub(env, uid) {
  return env.DB.prepare(
    `SELECT * FROM subscriptions WHERE user_id = ? AND status = 'active' AND expires_at > ?
     ORDER BY expires_at DESC LIMIT 1`).bind(uid, now()).first();
}
const sessionToken = (u, env) => signJwt({ uid: u.id, exp: now() + 60 * 60 * 24 * 30 }, env.JWT_SECRET);

// ---------- auth ----------
async function signup(req, env) {
  const b = await body(req);
  const first = (b.first_name || '').trim(), last = (b.last_name || '').trim();
  const email = (b.email || '').trim().toLowerCase();
  const phone = normPhone(b.phone);
  if (!first || !last) return fail('First and last name are required');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return fail('Invalid email');
  if (!phone) return fail('Invalid mobile number (use 01XXXXXXXXX)');
  if (!b.password || b.password.length < 6) return fail('Password must be at least 6 characters');
  if (b.password !== b.confirm_password) return fail('Passwords do not match');

  const dup = await env.DB.prepare('SELECT id FROM users WHERE email = ? OR phone = ?').bind(email, phone).first();
  if (dup) return fail('Email or mobile number already registered', 409);

  const salt = randomB64(16);
  const hash = await hashPw(b.password, salt);
  const role = env.ADMIN_EMAIL && email === env.ADMIN_EMAIL.toLowerCase() ? 'admin' : 'user';
  let referredBy = null;
  if (b.ref) {
    const r = await env.DB.prepare('SELECT id FROM users WHERE ref_code = ?').bind(String(b.ref)).first();
    referredBy = r ? r.id : null;
  }
  const res = await env.DB.prepare(
    `INSERT INTO users (first_name,last_name,email,phone,password_hash,salt,role,ref_code,referred_by,created_at)
     VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .bind(first, last, email, phone, hash, salt, role, randomB64(9), referredBy, now()).run();
  const user = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(res.meta.last_row_id).first();
  return json({ ok: true, token: await sessionToken(user, env), user: publicUser(user) }, 201);
}

// ---------- Google sign-in / sign-up (no password, no phone needed) ----------
// Google users get a placeholder phone ('g_...') and a random unusable password, so the existing tables work unchanged.
let _gk = { at: 0, keys: [] };
async function googleKeys(force) {
  if (!force && _gk.keys.length && Date.now() - _gk.at < 3600000) return _gk.keys;
  const d = await (await fetch('https://www.googleapis.com/oauth2/v3/certs')).json();
  _gk = { at: Date.now(), keys: d.keys || [] };
  return _gk.keys;
}
async function verifyGoogle(idToken, clientId) {
  try {
    const [h, p, sg] = String(idToken).split('.');
    if (!sg) return null;
    const head = JSON.parse(dec.decode(unb64u(h)));
    if (head.alg !== 'RS256') return null;
    const jwk = (await googleKeys()).find((k) => k.kid === head.kid) || (await googleKeys(true)).find((k) => k.kid === head.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, unb64u(sg), enc.encode(`${h}.${p}`)))) return null;
    const c = JSON.parse(dec.decode(unb64u(p)));
    if (!['accounts.google.com', 'https://accounts.google.com'].includes(c.iss)) return null;
    if (c.aud !== clientId || !(c.exp > now())) return null;
    if (!c.email || !(c.email_verified === true || c.email_verified === 'true')) return null;
    return c;
  } catch { return null; }
}
async function googleLogin(req, env) {
  if (!env.GOOGLE_CLIENT_ID) return fail('Google login is not set up yet', 501);
  const b = await body(req);
  const c = await verifyGoogle(b.credential, env.GOOGLE_CLIENT_ID);
  if (!c) return fail('Google login failed. Please try again.', 401);
  const email = String(c.email).toLowerCase();
  let user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  if (user) {
    if (user.status !== 'active') return fail('Account is banned', 403);
    return json({ ok: true, token: await sessionToken(user, env), user: publicUser(user) });
  }
  const salt = randomB64(16), hash = await hashPw(randomB64(24), salt);
  const role = env.ADMIN_EMAIL && email === env.ADMIN_EMAIL.toLowerCase() ? 'admin' : 'user';
  let referredBy = null;
  if (b.ref) {
    const r = await env.DB.prepare('SELECT id FROM users WHERE ref_code = ?').bind(String(b.ref)).first();
    referredBy = r ? r.id : null;
  }
  const first = String(c.given_name || c.name || email.split('@')[0]).trim().slice(0, 40) || 'User';
  const last = String(c.family_name || '-').trim().slice(0, 40) || '-';
  const res = await env.DB.prepare(
    `INSERT INTO users (first_name,last_name,email,phone,password_hash,salt,role,ref_code,referred_by,created_at)
     VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .bind(first, last, email, 'g_' + randomB64(9), hash, salt, role, randomB64(9), referredBy, now()).run();
  user = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(res.meta.last_row_id).first();
  return json({ ok: true, token: await sessionToken(user, env), user: publicUser(user), created: true }, 201);
}

async function login(req, env) {
  const b = await body(req);
  const id = String(b.identifier || '').trim().toLowerCase();
  const phone = normPhone(id);
  const user = await env.DB.prepare('SELECT * FROM users WHERE email = ? OR phone = ?').bind(id, phone || '-').first();
  if (!user || (await hashPw(b.password || '', user.salt)) !== user.password_hash) return fail('Wrong login details', 401);
  if (user.status !== 'active') return fail('Account is banned', 403);
  return json({ ok: true, token: await sessionToken(user, env), user: publicUser(user) });
}

async function changePassword(req, env, user) {
  const b = await body(req);
  if ((await hashPw(b.current_password || '', user.salt)) !== user.password_hash) return fail('Current password is wrong', 401);
  if (!b.new_password || b.new_password.length < 6) return fail('New password must be at least 6 characters');
  if (b.new_password !== b.confirm_password) return fail('Passwords do not match');
  const salt = randomB64(16);
  await env.DB.prepare('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?')
    .bind(await hashPw(b.new_password, salt), salt, user.id).run();
  return json({ ok: true });
}

async function updateProfile(req, env, user) {
  const b = await body(req);
  const first = (b.first_name || user.first_name).trim(), last = (b.last_name || user.last_name).trim();
  await env.DB.prepare('UPDATE users SET first_name = ?, last_name = ? WHERE id = ?').bind(first, last, user.id).run();
  return json({ ok: true });
}

// ---------- plans / trial ----------
async function listPlans(env) {
  const { results } = await env.DB.prepare('SELECT * FROM plans WHERE active = 1 ORDER BY sort, id').all();
  return json({ ok: true, plans: results });
}
async function myPlans(env, user) {
  const { results } = await env.DB.prepare('SELECT * FROM subscriptions WHERE user_id = ? ORDER BY id DESC').bind(user.id).all();
  const t = now();
  const history = results.map((s) => ({ ...s, state: s.status === 'active' && s.expires_at > t ? 'active' : 'expired' }));
  const settings = await getSettings(env);
  return json({
    ok: true,
    active: history.find((s) => s.state === 'active') || null,
    history,
    trial_available: !user.trial_used,
    trial: { days: +settings.trial_days, tx: +settings.trial_tx, devices: +settings.trial_devices, brands: +settings.trial_brands },
  });
}
async function startTrial(env, user) {
  if (user.trial_used) return fail('Free trial already used', 409);
  if (await activeSub(env, user.id)) return fail('You already have an active plan', 409);
  const s = await getSettings(env);
  const t = now();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO subscriptions (user_id,plan_id,name,is_trial,starts_at,expires_at,brands,devices,tx_limit)
       VALUES (?,NULL,?,1,?,?,?,?,?)`)
      .bind(user.id, `${s.trial_days} Days Free Trial`, t, t + s.trial_days * 86400, +s.trial_brands, +s.trial_devices, +s.trial_tx),
    env.DB.prepare('UPDATE users SET trial_used = 1 WHERE id = ?').bind(user.id),
  ]);
  return json({ ok: true });
}

// grant a plan: used by admin now, and by the payment flow in a later step.
// An upgrade cancels the current subscription so the new limits apply immediately.
async function grantPlan(env, userId, planId) {
  const plan = await env.DB.prepare('SELECT * FROM plans WHERE id = ?').bind(planId).first();
  if (!plan) return null;
  const t = now();
  // renewing the SAME plan while it is still running: the remaining days are kept and the new days are added on top
  const cur = await activeSub(env, userId);
  const start = cur && cur.plan_id === plan.id ? cur.expires_at : t;
  await env.DB.batch([
    env.DB.prepare(`UPDATE subscriptions SET status = 'cancelled' WHERE user_id = ? AND status = 'active'`).bind(userId),
    env.DB.prepare(
      `INSERT INTO subscriptions (user_id,plan_id,name,is_trial,starts_at,expires_at,brands,devices,tx_limit)
       VALUES (?,?,?,0,?,?,?,?,?)`)
      .bind(userId, plan.id, plan.name, t, start + plan.days * 86400, plan.brands, plan.devices, plan.tx_limit),
  ]);
  return plan;
}

// ---------- admin ----------
async function admin(req, env, path, method, adminUser) {
  if (path === '/api/admin/brands' && method === 'GET') {
    const { results } = await env.DB.prepare(`SELECT b.id,b.user_id,b.name,b.domain,b.active,u.first_name,u.last_name,u.email
      FROM brands b JOIN users u ON u.id=b.user_id ORDER BY b.id DESC LIMIT 300`).all();
    return json({ ok: true, brands: results });
  }
  let bm = path.match(/^\/api\/admin\/brands\/(\d+)$/);
  if (bm && method === 'DELETE') {
    const id = +bm[1];
    const brand = await env.DB.prepare('SELECT id FROM brands WHERE id=?').bind(id).first();
    if (!brand) return fail('Brand not found', 404);
    const pending = await env.DB.prepare(`SELECT COUNT(*) c FROM invoices i JOIN payments p ON p.invoice_id=i.payment_invoice
      WHERE i.brand_id=? AND p.status='pending'`).bind(id).first('c');
    if (pending) return fail('এই Brand-এ Pending Payment আছে। আগে সেগুলো শেষ হতে দিন।', 409);
    await env.DB.batch([
      env.DB.prepare('UPDATE brands SET active=0 WHERE id=?').bind(id),
      env.DB.prepare('DELETE FROM settings WHERE key=?').bind('bsub_' + id),
    ]);
    return json({ ok: true, disabled: true });
  }
  if (path === '/api/admin/stats' && method === 'GET') {
    const q = (sql) => env.DB.prepare(sql).first('c');
    return json({
      ok: true,
      users: await q('SELECT COUNT(*) c FROM users'),
      banned: await q(`SELECT COUNT(*) c FROM users WHERE status = 'banned'`),
      active_subscriptions: await env.DB.prepare(
        `SELECT COUNT(*) c FROM subscriptions WHERE status = 'active' AND expires_at > ?`).bind(now()).first('c'),
    });
  }
  if (path === '/api/admin/users' && method === 'GET') {
    const q = (new URL(req.url).searchParams.get('q') || '').trim().slice(0, 60);
    if (q) {   // admin search: name / email / phone / id
      const like = '%' + q.replace(/[\\%_]/g, (c) => '\\' + c) + '%';
      const { results } = await env.DB.prepare(
        `SELECT id, first_name, last_name, email, phone, role, status, trial_used, balance, created_at
         FROM users WHERE CAST(id AS TEXT) = ? OR email LIKE ? ESCAPE '\\' OR phone LIKE ? ESCAPE '\\'
         OR (first_name || ' ' || last_name) LIKE ? ESCAPE '\\' ORDER BY id DESC LIMIT 20`).bind(q, like, like, like).all();
      return json({ ok: true, users: results });
    }
    const { results } = await env.DB.prepare(
      `SELECT id, first_name, last_name, email, phone, role, status, trial_used, created_at
       FROM users ORDER BY id DESC LIMIT 200`).all();
    return json({ ok: true, users: results });
  }
  let m = path.match(/^\/api\/admin\/users\/(\d+)$/);
  if (m && method === 'PATCH') {                      // ban / unban / make admin
    const b = await body(req);
    if (b.status && !['active', 'banned'].includes(b.status)) return fail('Bad status');
    if (b.role && !['user', 'admin'].includes(b.role)) return fail('Bad role');
    await env.DB.prepare('UPDATE users SET status = COALESCE(?, status), role = COALESCE(?, role) WHERE id = ?')
      .bind(b.status || null, b.role || null, +m[1]).run();
    return json({ ok: true });
  }
  m = path.match(/^\/api\/admin\/users\/(\d+)\/balance$/);
  if (m && method === 'POST') {                       // manually add balance to a user
    const b = await body(req);
    const amt = Math.round(+b.amount * 100) / 100;
    if (!(amt > 0) || amt > 10000000) return fail('সঠিক পরিমাণ দিন');
    const u = await env.DB.prepare('SELECT id FROM users WHERE id = ?').bind(+m[1]).first();
    if (!u) return fail('User not found', 404);
    await env.DB.prepare('UPDATE users SET balance = COALESCE(balance, 0) + ? WHERE id = ?').bind(amt, u.id).run();
    const nb = await env.DB.prepare('SELECT balance FROM users WHERE id = ?').bind(u.id).first('balance');
    return json({ ok: true, balance: nb });
  }
  m = path.match(/^\/api\/admin\/users\/(\d+)\/balance-history$/);
  if (m && method === 'GET') {
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS balance_adjustments (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, admin_id INTEGER NOT NULL,
      amount REAL NOT NULL, reason TEXT NOT NULL, balance_after REAL NOT NULL, created_at INTEGER NOT NULL
    )`).run();
    const { results } = await env.DB.prepare(`SELECT id,amount,reason,balance_after,created_at FROM balance_adjustments WHERE user_id=? ORDER BY id DESC LIMIT 30`).bind(+m[1]).all();
    return json({ ok: true, history: results });
  }
  m = path.match(/^\/api\/admin\/users\/(\d+)\/deduct$/);
  if (m && method === 'POST') {
    const b = await body(req);
    const amt = Math.round(Number(b.amount) * 100) / 100;
    const reason = String(b.reason || 'Admin balance adjustment').trim().slice(0, 160);
    if (!(amt > 0) || !Number.isFinite(amt) || amt > 10000000) return fail('সঠিক পরিমাণ দিন');
    const uid = +m[1];
    const u = await env.DB.prepare('SELECT id FROM users WHERE id=?').bind(uid).first();
    if (!u) return fail('User not found', 404);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS balance_adjustments (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, admin_id INTEGER NOT NULL,
      amount REAL NOT NULL, reason TEXT NOT NULL, balance_after REAL NOT NULL, created_at INTEGER NOT NULL
    )`).run();
    const debit = await env.DB.prepare('UPDATE users SET balance=COALESCE(balance,0)-? WHERE id=? AND COALESCE(balance,0)>=?').bind(amt, uid, amt).run();
    if (!debit.meta.changes) return fail('User-এর পর্যাপ্ত Balance নেই', 409);
    const after = await env.DB.prepare('SELECT balance FROM users WHERE id=?').bind(uid).first('balance');
    await env.DB.prepare(`INSERT INTO balance_adjustments (user_id,admin_id,amount,reason,balance_after,created_at) VALUES (?,?,?,?,?,?)`)
      .bind(uid, adminUser.id, -amt, reason, after, now()).run();
    return json({ ok: true, balance: after, deducted: amt });
  }
  m = path.match(/^\/api\/admin\/users\/(\d+)\/plan$/);
  if (m && method === 'POST') {                       // give a plan to a user
    const b = await body(req);
    const plan = await grantPlan(env, +m[1], +b.plan_id);
    return plan ? json({ ok: true }) : fail('Plan not found', 404);
  }
  if (path === '/api/admin/plans' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT * FROM plans ORDER BY sort, id').all();
    return json({ ok: true, plans: results });
  }
  if (path === '/api/admin/plans' && method === 'POST') {
    const b = await body(req);
    const nm = String(b.name || '').trim().slice(0, 60);
    if (!nm || !(+b.days >= 1) || !(+b.price >= 0) || !(+b.brands >= 1) || !(+b.devices >= 1)) return fail('নাম, মেয়াদ, দাম, ডিভাইস ও ব্র্যান্ড ঠিকভাবে দিন');
    const txl = b.tx_limit === null || b.tx_limit === undefined || b.tx_limit === '' ? null : Math.floor(+b.tx_limit);
    if (txl !== null && !(txl >= 1)) return fail('ট্রানজ্যাকশন লিমিট ঠিক নয়');
    await env.DB.prepare('INSERT INTO plans (name,days,price,brands,devices,tx_limit,sort) VALUES (?,?,?,?,?,?,?)')
      .bind(nm, Math.floor(+b.days), +b.price, Math.floor(+b.brands), Math.floor(+b.devices), txl, +b.sort || 99).run();
    return json({ ok: true }, 201);
  }
  m = path.match(/^\/api\/admin\/plans\/(\d+)$/);
  if (m && method === 'PUT') {                        // edit price & limits
    const b = await body(req);
    await env.DB.prepare(
      `UPDATE plans SET name = COALESCE(?, name), days = COALESCE(?, days), price = COALESCE(?, price),
       brands = COALESCE(?, brands), devices = COALESCE(?, devices), active = COALESCE(?, active),
       sort = COALESCE(?, sort) WHERE id = ?`)
      .bind(b.name ?? null, b.days ?? null, b.price ?? null, b.brands ?? null, b.devices ?? null,
        b.active ?? null, b.sort ?? null, +m[1]).run();
    if ('tx_limit' in b) await env.DB.prepare('UPDATE plans SET tx_limit = ? WHERE id = ?').bind(b.tx_limit, +m[1]).run();
    return json({ ok: true });
  }
  if (path === '/api/admin/settings' && method === 'GET') return json({ ok: true, settings: await getSettings(env) });
  if (path === '/api/admin/settings' && method === 'PUT') {   // trial days / tx / devices / brands
    const b = await body(req);
    if (b.site_logo && !LOGO_RE.test(b.site_logo)) return fail('Logo invalid or too large');
    if (b.site_color && !/^#[0-9a-fA-F]{6}$/.test(b.site_color)) return fail('Bad color');
    if ('base_domain' in b) { b.base_domain = String(b.base_domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''); if (b.base_domain && !/^([a-z0-9-]+\.)+[a-z]{2,}$/.test(b.base_domain)) return fail('ডোমেইন ঠিক নয় (যেমন nfpay.com)'); }
    const allowed = ['base_domain', 'trial_days', 'trial_tx', 'trial_devices', 'trial_brands', 'pay_bkash', 'pay_nagad', 'pay_rocket', 'pay_upay', 'pay_bank', 'on_bkash', 'on_nagad', 'on_rocket', 'on_upay', 'on_bank', 'min_bkash', 'min_nagad', 'min_rocket', 'min_upay', 'min_bank', 'max_bkash', 'max_nagad', 'max_rocket', 'max_upay', 'max_bank', 'site_name', 'site_logo', 'site_color', 'apk_url', 'support_url', 'system_on'];
    const keys = Object.keys(b).filter((k) => allowed.includes(k));
    if (!keys.length) return json({ ok: true });   // nothing to save (avoids D1 'No SQL statements' error)
    await env.DB.batch(keys.map((k) =>
      env.DB.prepare('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
        .bind(k, String(k === 'base_domain' || k.startsWith('pay_') || k.startsWith('site_') || k === 'apk_url' || k === 'support_url' ? b[k] : +b[k]))));
    return json({ ok: true });
  }
  return fail('Not found', 404);
}

// ---------- gateway (step 2): brands, devices, SMS, payments, checkout ----------
const GW = {
  bkash: ['bKash', 'bKash অ্যাপ খুলুন → Send Money চাপুন → নিচের নম্বরে টাকা পাঠান → পেমেন্ট শেষে TrxID কপি করে এখানে বসান'],
  nagad: ['Nagad', 'Nagad অ্যাপ খুলুন → Send Money চাপুন → নিচের নম্বরে টাকা পাঠান → TxnID কপি করে এখানে বসান'],
  rocket: ['Rocket', 'Rocket অ্যাপ বা *322# → Send Money → নিচের নম্বরে টাকা পাঠান → TxnID কপি করে এখানে বসান'],
  bank: ['Bank', 'ব্যাংক অ্যাপ বা ইন্টারনেট ব্যাংকিং খুলুন → নিচের অ্যাকাউন্ট/নম্বরে টাকা পাঠান → রেফারেন্স/ট্রানজ্যাকশন আইডি কপি করে এখানে বসান'],
  upay: ['Upay', 'Upay অ্যাপ খুলুন → Send Money → নিচের নম্বরে টাকা পাঠান → TrxID কপি করে এখানে বসান'],
};
const USSD = { bkash: '*247#', nagad: '*167#', rocket: '*322#', upay: '*268#' };
const GW_LOGO = {
  bkash: 'https://i.supaimg.com/7c5229c6-5d12-4f3a-a1cc-18077511715f/8cce1baf-5fe2-4c26-abbc-87c9f87e28a0.png',
  nagad: 'https://i.supaimg.com/7c5229c6-5d12-4f3a-a1cc-18077511715f/2107db78-d22e-4706-8e81-d3efb4f7e066.png',
  upay: 'https://i.supaimg.com/7c5229c6-5d12-4f3a-a1cc-18077511715f/3b4e2d3b-bacd-45a6-bc81-6b8fe495c738.png',
  rocket: 'https://i.supaimg.com/7c5229c6-5d12-4f3a-a1cc-18077511715f/42d194b4-63ec-4b80-b13b-054071bc2746.png',
};
const GW_COLOR = { bkash: '#d1286e', nagad: '#c80000', rocket: '#8c3494', upay: '#1b4b9b', bank: '#2d3a8c' };
const LOGO_RE = /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+\/=]{20,250000}$/;
const HEX_RE = /^#[0-9a-fA-F]{6}$/;
const DEFAULT_LOGO = 'https://i.supaimg.com/7c5229c6-5d12-4f3a-a1cc-18077511715f/bfa50e81-3559-426a-b7e9-65aa6ed66639.png';
// first valid uploaded logo (data URL), else the default NF Pay logo
const logoSrc = (...c) => c.find((x) => LOGO_RE.test(x || '')) || DEFAULT_LOGO;
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// wallet limits: min 0 = no minimum, max 0 = no maximum
const amtOk = (n, amount) => amount >= (+n.min_amount || 0) && (!(+n.max_amount > 0) || amount <= +n.max_amount);
// wallets a brand has switched ON (with a number) that accept this amount
async function brandWallets(env, brandId, amount) {
  const { results } = await env.DB.prepare(`SELECT code, number, min_amount, max_amount FROM brand_gateways WHERE brand_id=? AND active=1 AND number != ''`).bind(brandId).all();
  return results.filter((n) => GW[n.code] && (amount == null || amtOk(n, amount)));
}

// Only the SENDER decides the gateway (never the message text), and ordinary phone numbers are never trusted.
// bKash/Nagad/Upay send from a name (e.g. "bKash"), Rocket from shortcode 16216. A friend's phone number is 'other'.
function detectGateway(sender) {
  const raw = String(sender || '').trim();
  if (/^\+?[\d\s-]{10,}$/.test(raw)) return 'other';            // normal mobile number -> untrusted
  const s = raw.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (s.includes('bkash')) return 'bkash';
  if (s.includes('nagad')) return 'nagad';
  if (s === '16216' || s.includes('rocket')) return 'rocket';
  if (s.includes('upay')) return 'upay';
  if (s.includes('bank')) return 'bank';
  return 'other';
}
function parseSms(text) {
  const a = text.match(/(?:Tk\.?|BDT|৳)\s?([\d,]+(?:\.\d+)?)/i);
  const t = text.match(/(?:TrxID|TxnID|Txn\s?ID|Trx\s?ID|TransactionID|Ref(?:erence)?)\s*[:\-]?\s*([A-Za-z0-9]{6,})/i);
  return {
    amount: a ? parseFloat(a[1].replace(/,/g, '')) : null,
    trx: t ? t[1].toUpperCase() : null,
    incoming: /receiv|credited|cash.?in|deposit/i.test(text),
  };
}

async function brandAuth(req, env) {
  const id = req.headers.get('X-Client-ID'), sec = req.headers.get('X-Secret-Key'), bk = req.headers.get('X-Brand-Key');
  if (!id || !sec || !bk) return null;
  return env.DB.prepare('SELECT * FROM brands WHERE client_id=? AND secret_key=? AND brand_key=? AND active=1').bind(id, sec, bk).first();
}

async function completePayment(env, ctx, p, sms, gw) {
  const isMerchant = (p.purpose || 'merchant') === 'merchant';
  const sub = isMerchant ? await activeSub(env, p.user_id) : null;
  if (isMerchant && !sub) return 'expired';                 // plan over: SMS stays saved (unused) so it can still be matched after renewal
  // Atomically claim the SMS and complete only a still-pending invoice.
  // The SMS must belong to this account, be incoming, and remain unused.
  const result = await env.DB.batch([
    env.DB.prepare(`UPDATE sms SET used=1, payment_id=?
      WHERE id=? AND user_id=? AND trx_id=? AND incoming=1 AND used=0
      AND EXISTS (SELECT 1 FROM payments WHERE id=? AND status='pending')`)
      .bind(p.id, sms.id, p.user_id, sms.trx_id, p.id),
    env.DB.prepare(`UPDATE payments SET status='completed', trx_id=?, gateway=?, completed_at=?
      WHERE id=? AND status='pending'
      AND EXISTS (SELECT 1 FROM sms WHERE id=? AND used=1 AND payment_id=?)`)
      .bind(sms.trx_id, gw, now(), p.id, sms.id, p.id),
  ]);
  if (!result[1]?.meta?.changes) return false;               // TrxID already used or invoice already completed
  if (sub) await env.DB.prepare('UPDATE subscriptions SET tx_used = tx_used + 1 WHERE id=?').bind(sub.id).run();
  if (p.purpose === 'plan') await grantPlan(env, p.buyer_id, p.plan_id);
  if (p.purpose === 'fund') await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id=?').bind(p.amount, p.buyer_id).run();
  if (p.webhook_url) {
    const brand = await env.DB.prepare('SELECT secret_key FROM brands WHERE id=?').bind(p.brand_id).first();
    const payload = JSON.stringify({ invoice_id: p.invoice_id, order_id: p.order_id, status: 'completed', amount: p.amount, trx_id: sms.trx_id, gateway: gw });
    const sig = b64u(await crypto.subtle.sign('HMAC', await hmacKey(brand.secret_key), enc.encode(payload)));
    ctx.waitUntil(fetch(p.webhook_url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-NF-Signature': sig }, body: payload }).catch(() => {}));
  }
  return true;
}

// ---------- payment page: per-brand customisation ----------
const PAGE_LAYOUTS = ['card', 'minimal', 'center'];
const jsonJs = (v) => JSON.stringify(v).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
const HTML_HEAD = { 'Content-Type': 'text/html;charset=utf-8' };
// merchant-written HTML/JS runs in a sandbox (no cookies/storage/same-origin access), so it cannot touch anything else
const CUSTOM_HEAD = { ...HTML_HEAD, 'Content-Security-Policy': 'sandbox allow-scripts allow-forms allow-popups', 'X-Content-Type-Options': 'nosniff' };

function parsePage(raw) {
  try { const p = JSON.parse(raw || '{}'); return p && typeof p === 'object' ? p : {}; } catch { return {}; }
}
function cleanPage(x) {
  x = x && typeof x === 'object' ? x : {};
  const t = (v, n) => String(v ?? '').trim().slice(0, n);
  const steps = {};
  for (const code of Object.keys(GW)) {
    const raw = x.steps && x.steps[code];
    const arr = Array.isArray(raw) ? raw : String(raw ?? '').split('\n');
    const clean = arr.map((l) => t(l, 200)).filter(Boolean).slice(0, 8);
    if (clean.length) steps[code] = clean;
  }
  return {
    title: t(x.title, 80), note: t(x.note, 300), btn: t(x.btn, 30), success: t(x.success, 120),
    layout: PAGE_LAYOUTS.includes(x.layout) ? x.layout : 'card',
    steps,
    css: String(x.css ?? '').replace(/</g, '').slice(0, 4000),   // no '<' at all: CSS can never break out of <style>
    use_html: !!x.use_html,
    html: String(x.html ?? '').slice(0, 20000),
  };
}
function gwView(nums, page) {
  return nums.filter((n) => GW[n.code]).map((n) => ({
    code: n.code, name: GW[n.code][0], number: n.number, min: +n.min_amount || 0, max: +n.max_amount || 0,
    ussd: USSD[n.code] || '', logo: GW_LOGO[n.code] || '', color: GW_COLOR[n.code] || '#6c5ce7',
    custom: !!(page.steps && page.steps[n.code]),
    steps: (page.steps && page.steps[n.code]) || GW[n.code][1].split('→').map((s) => s.trim()),
  }));
}
// everything a payment page needs: brand look, custom page settings, and the wallets to show
async function payContext(env, p) {
  const st = await getSettings(env);
  let brand = { name: st.site_name || 'NF PAY', logo: st.site_logo, color: st.site_color }, nums;
  if ((p.purpose || 'merchant') === 'merchant') {
    brand = (await env.DB.prepare('SELECT * FROM brands WHERE id=?').bind(p.brand_id).first()) || brand;
    nums = await brandWallets(env, p.brand_id, +p.amount);
  } else {   // platform checkout (plan / add fund): admin controls on/off + limits from Settings
    nums = Object.keys(GW).map((code) => ({ code, number: st['pay_' + code] || '', active: st['on_' + code] !== '0', min_amount: st['min_' + code], max_amount: st['max_' + code] }))
      .filter((n) => n.number && n.active && amtOk(n, +p.amount));
  }
  const page = parsePage(brand.page);
  return { brand, siteLogo: st.site_logo, support: st.support_url || '', page, gws: gwView(nums, page) };
}
function pageResponse(p, c, origin, demo) {
  const custom = c.page.use_html && c.page.html;
  const html = custom ? customCheckoutPage(p, c.brand, c.gws, c.page, c.siteLogo, origin, demo)
                      : checkoutPage(p, c.brand, c.gws, c.page, c.siteLogo, demo, c.support);
  return new Response(html, { headers: custom ? CUSTOM_HEAD : HTML_HEAD });
}

function checkoutPage(p, brand, gws, page, siteLogo, demo, support) {
  const C = HEX_RE.test(brand.color || '') ? brand.color : '#6c5ce7';
  const dark = !!brand.dark;
  const paid = p.status === 'completed';
  const data = {
    invoice: p.invoice_id, amount: +p.amount || 0, name: page.title || brand.name, logo: logoSrc(brand.logo, siteLogo), color: C,
    support: /^https?:\/\//i.test(support || '') ? support : '', redirect: p.redirect_url || '', demo: !!demo, paid,
    ok: page.success || '✅ Payment Complete! পেমেন্ট সম্পন্ন হয়েছে।', btn: page.btn || 'VERIFY', note: page.note || '',
    gws: gws.map((g) => ({ code: g.code, name: g.name, number: g.number, ussd: g.ussd, logo: g.logo, color: g.color, steps: g.custom ? g.steps : null, dsteps: g.steps })),
  };
  const bg = dark ? '#14152a' : C + '14', cardBg = dark ? '#1f2040' : '#fff', fg = dark ? '#eceefb' : '#1a1d3a';
  return `<!doctype html><html lang="bn"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(data.name)} - Pay</title><link rel="icon" href="${esc(data.logo)}"><style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Noto Sans Bengali",sans-serif;background:${bg};color:${fg};padding-bottom:96px}
.w{max-width:480px;margin:0 auto;padding:14px}
.top{background:${cardBg};border-radius:20px;padding:10px 14px;display:flex;align-items:center;justify-content:space-between;min-height:56px;box-shadow:0 4px 16px #0000000d}
.ib{background:none;border:0;font-size:28px;color:inherit;cursor:pointer;padding:4px 10px;line-height:1}
.hero{text-align:center;margin:22px 0 14px}.hero .lg{width:104px;height:104px;border-radius:50%;background:#fff;border:2px solid ${C}33;display:flex;align-items:center;justify-content:center;margin:0 auto 10px;overflow:hidden}
.hero .lg img{max-width:80%;max-height:80%}.hero h2{margin:6px 0;font-size:26px}.amt{font-size:34px;font-weight:800;color:${C}}
.acts{display:flex;gap:12px;justify-content:center;margin:12px 0}.act{width:56px;height:56px;border-radius:18px;background:${cardBg};border:1px solid #0001;font-size:24px;cursor:pointer;box-shadow:0 4px 12px #0000000d;color:inherit}
.info{display:none;background:${cardBg};border-radius:16px;padding:12px 16px;margin-bottom:12px;line-height:1.7}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:16px}
.m{background:${cardBg};border:1px solid #0002;border-radius:16px;overflow:hidden;cursor:pointer;text-align:center;padding:0}
.m .im{height:84px;display:flex;align-items:center;justify-content:center;padding:10px;background:#fff}.m .im img{max-height:100%;max-width:100%;object-fit:contain}
.m .im b{font-size:20px;color:#333}.m .lb{border-top:1px solid #0001;padding:10px 4px;font-size:14px;color:inherit}
.m:active{transform:scale(.97)}
.logo2{background:#fff;border-radius:16px;margin:14px 0;padding:18px;text-align:center}.logo2 img{height:64px;max-width:70%;object-fit:contain}.logo2 b{font-size:24px;color:#333}
.box{border-radius:20px;padding:20px;color:#fff}.box h3{text-align:center;margin:0 0 14px;font-size:20px}
.box input{width:100%;padding:16px;border-radius:16px;border:2px solid #2a4bd8;font-size:17px;text-align:center;background:#fff;color:#223;outline:0}
.box ul{list-style:none;padding:0;margin:14px 0 0}.box li{padding:14px 0;border-bottom:1px solid #fff8;line-height:1.6}.box li:last-child{border:0}
.y{color:#ffe600;font-weight:700}.cp{background:#0004;color:#fff;border:0;border-radius:8px;padding:6px 14px;margin-left:6px;cursor:pointer;font-size:15px}
#msg{margin-top:12px;text-align:center;font-weight:700;min-height:22px}
.bar{position:fixed;left:0;right:0;bottom:0;padding:22px 10px;border:0;border-radius:28px 28px 0 0;color:#fff;font-size:20px;font-weight:700;width:100%;cursor:pointer;display:none}
.done{text-align:center;padding:50px 10px;font-size:22px;font-weight:700}
${page.css || ''}
</style></head><body><div class="w">
<div class="top"><button class="ib" id="bk" aria-label="back">‹</button><button class="ib" id="cl" aria-label="close">✕</button></div>
<div id="v-list"><div class="hero"><div class="lg"><img id="lg" alt=""></div><h2 id="nm"></h2><div class="amt" id="am"></div><div id="nt" style="opacity:.8;margin-top:4px"></div></div>
<div class="acts"><button class="act" id="sup" aria-label="support">🎧</button><button class="act" id="inf" aria-label="info">ⓘ</button></div>
<div class="info" id="infb"></div><div class="grid" id="grid"></div><div id="empty" style="text-align:center;margin-top:30px;display:none">এই পরিমাণের জন্য কোনো পেমেন্ট মাধ্যম চালু নেই।</div></div>
<div id="v-pay" style="display:none"><div class="logo2" id="plg"></div><div class="box" id="pbox"><h3>ট্রান্সজেকশন আইডি দিন</h3>
<input id="trx" placeholder="ট্রান্সজেকশন আইডি দিন" autocomplete="off"><ul id="steps"></ul><div id="msg"></div></div></div>
<div id="v-done" class="done" style="display:none"></div>
</div><button class="bar" id="vb"></button><script>
var D=${jsonJs(data)},I=D.invoice,cur=null,busy=false;
function $(i){return document.getElementById(i)}
function E(t,c,x){var e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e}
function show(v){['v-list','v-pay','v-done'].forEach(function(k){$(k).style.display=k===v?'block':'none'});$('vb').style.display=v==='v-pay'?'block':'none';$('bk').style.visibility=v==='v-pay'?'visible':'hidden';window.scrollTo(0,0)}
$('lg').src=D.logo;$('nm').textContent=D.name;$('am').textContent='৳'+D.amount.toFixed(2);$('nt').textContent=D.note;$('vb').textContent=D.btn;
$('infb').innerHTML='';[['Invoice ID',D.invoice],['Amount','৳'+D.amount.toFixed(2)]].forEach(function(r){var d=E('div');d.appendChild(document.createTextNode(r[0]+': '));d.appendChild(E('b',null,r[1]));$('infb').appendChild(d)});
$('inf').onclick=function(){var b=$('infb');b.style.display=b.style.display==='block'?'none':'block'};
if(D.support){$('sup').onclick=function(){window.open(D.support,'_blank','noopener')}}else{$('sup').style.display='none'}
$('cl').onclick=function(){if(D.redirect&&!D.demo)location.href=D.redirect;else if(cur)history.back()};
$('bk').onclick=function(){history.back()};
D.gws.forEach(function(g){var c=E('div','m');c.setAttribute('role','button');var im=E('div','im');
 if(g.logo){var i=E('img');i.src=g.logo;i.alt=g.name;im.appendChild(i)}else im.appendChild(E('b',null,g.name));
 c.appendChild(im);c.appendChild(E('div','lb',g.name+(g.code==='bank'?' Transfer':' Send Money')));c.onclick=function(){open_(g.code,true)};$('grid').appendChild(c)});
if(!D.gws.length)$('empty').style.display='block';
function line(parts){var li=E('li');parts.forEach(function(x){if(typeof x==='string')li.appendChild(document.createTextNode(x));else if(x.nodeType)li.appendChild(x);else li.appendChild(E('span','y',x.y))});return li}
function open_(code,push){var g=D.gws.filter(function(x){return x.code===code})[0];if(!g)return;cur=g;if(push)history.pushState({g:code},'');
 var pl=$('plg');pl.innerHTML='';if(g.logo){var i=E('img');i.src=g.logo;i.alt=g.name;pl.appendChild(i)}else pl.appendChild(E('b',null,g.name));
 $('pbox').style.background=g.color;$('vb').style.background=g.color;$('msg').textContent='';$('trx').value='';
 var ul=$('steps');ul.innerHTML='';var N=g.name.toUpperCase();
 var cb=E('button','cp','Copy');cb.onclick=function(){try{navigator.clipboard.writeText(g.number)}catch(e){}cb.textContent='Copied!';setTimeout(function(){cb.textContent='Copy'},1500)};
 var numLine=line(['প্রাপক নম্বর হিসেবে এই নম্বরটি লিখুন: ',{y:g.number},cb]),amtLine=line(['টাকার পরিমাণ: ',{y:'৳'+D.amount.toFixed(2)}]);
 if(g.steps){ul.appendChild(numLine);ul.appendChild(amtLine);g.steps.forEach(function(s){ul.appendChild(line([s]))})}
 else if(g.ussd){[line([{y:g.ussd},' ডায়াল করে আপনার '+N+' মোবাইল মেনুতে যান অথবা '+N+' অ্যাপে যান।']),line([{y:'"Send Money"'},' -এ ক্লিক করুন।']),numLine,amtLine,
  line(['নিশ্চিত করতে এখন আপনার '+N+' মোবাইল মেনু পিন লিখুন।']),line(['সবকিছু ঠিক থাকলে, আপনি '+N+' থেকে একটি নিশ্চিতকরণ বার্তা পাবেন।']),
  line(['এখন উপরের বক্সে আপনার ',{y:'Transaction ID'},' দিন এবং নিচের ',{y:'VERIFY'},' বাটনে ক্লিক করুন।'])].forEach(function(l){ul.appendChild(l)})}
 else{ul.appendChild(numLine);ul.appendChild(amtLine);g.dsteps.forEach(function(s){ul.appendChild(line([s]))})}
 show('v-pay')}
window.addEventListener('popstate',function(e){if(e.state&&e.state.g)open_(e.state.g,false);else{cur=null;show('v-list')}});
function finish(u){$('v-done').textContent=D.ok+(u?' রিডাইরেক্ট হচ্ছে...':'');show('v-done');$('bk').style.visibility='hidden';if(u)setTimeout(function(){location.href=u},2500)}
$('vb').onclick=async function(){if(busy||!cur)return;var m=$('msg');if(D.demo){m.textContent='প্রিভিউ মোড: এখানে আসল পেমেন্ট হয় না';return}
 var t=$('trx').value.trim();if(!t){m.textContent='Transaction ID দিন';return}
 if(!/^[A-Za-z0-9]{6,20}$/.test(t)){m.textContent='❌ ভুল Transaction ID হয়েছে। সঠিক Transaction ID দিন।';return}
 busy=true;m.textContent='যাচাই করা হচ্ছে...';
 try{var r=await fetch('/api/pay/'+I+'/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({gateway:cur.code,trx_id:t})});var d=await r.json();if(d.ok)finish(d.redirect);else m.textContent='❌ '+d.error}catch(e){m.textContent='❌ নেটওয়ার্ক সমস্যা'}
 busy=false};
history.replaceState({g:null},'');
if(D.paid)finish('');else{show('v-list');if(!D.demo)setInterval(async function(){try{var d=await(await fetch('/api/pay/'+I+'/status')).json();if(d.status==='completed')finish(d.redirect_url)}catch(e){}},4000)}
</script></body></html>`;
}

// merchant's own HTML/JS page. Helpers: window.NFPAY (data) + NFPAY.verify / status / watch / done
function customCheckoutPage(p, brand, gws, page, siteLogo, origin, demo) {
  const C = HEX_RE.test(brand.color || '') ? brand.color : '#6c5ce7';
  const logoUrl = logoSrc(brand.logo, siteLogo);
  const data = {
    invoice_id: p.invoice_id, amount: p.amount, status: p.status, demo: !!demo, redirect_url: p.redirect_url || null, api: origin,
    brand: { name: brand.name, logo: logoUrl, color: C, dark: !!brand.dark },
    texts: { title: page.title || '', note: page.note || '', btn: page.btn || '', success: page.success || '' },
    gateways: gws,
  };
  const subs = { amount: esc(p.amount), brand: esc(page.title || brand.name), logo: esc(logoUrl), color: C, invoice: esc(p.invoice_id) };
  const html = page.html.replace(/\{\{\s*(amount|brand|logo|color|invoice)\s*\}\}/g, (_, k) => subs[k]);
  const helper = 'window.NFPAY=' + jsonJs(data) + ';' +
    'NFPAY.verify=async function(gateway,trx){if(NFPAY.demo)return{ok:false,error:"প্রিভিউ মোড: আসল পেমেন্ট হয় না"};' +
    'try{var r=await fetch(NFPAY.api+"/api/pay/"+NFPAY.invoice_id+"/verify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({gateway:gateway,trx_id:trx})});return await r.json()}catch(e){return{ok:false,error:"নেটওয়ার্ক সমস্যা"}}};' +
    'NFPAY.status=async function(){var r=await fetch(NFPAY.api+"/api/pay/"+NFPAY.invoice_id+"/status");return r.json()};' +
    'NFPAY.watch=function(cb,ms){var t=setInterval(async function(){try{var d=await NFPAY.status();if(d.status==="completed"){clearInterval(t);cb(d)}}catch(e){}},ms||4000);return function(){clearInterval(t)}};' +
    'NFPAY.done=function(d){var u=(d&&(d.redirect||d.redirect_url))||NFPAY.redirect_url;if(u)setTimeout(function(){location.href=u},1500)};';
  return `<!doctype html><html lang="bn"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(page.title || brand.name)}</title><link rel="icon" href="${esc(logoUrl)}"><script>${helper}</script></head><body>${html}</body></html>`;
}

function invoicePage(r, origin, siteLogo) {
  const C = HEX_RE.test(r.color || '') ? r.color : '#6c5ce7';
  const logoUrl = logoSrc(r.logo, siteLogo);
  const logo = `<img src="${logoUrl}" alt="" style="height:44px;border-radius:8px">`;
  const paid = r.status === 'completed';
  return `<!doctype html><html lang="bn"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Invoice - ${esc(r.bname)}</title><link rel="icon" href="${logoUrl}"><style>
body{margin:0;font-family:system-ui,sans-serif;background:#f4f5fb;color:#1a1d3a}.c{max-width:520px;margin:0 auto;padding:16px}
.card{background:#fff;border-radius:18px;padding:22px;box-shadow:0 6px 24px ${C}22}.row{display:flex;justify-content:space-between;align-items:center;gap:8px}
.amt{font-size:34px;font-weight:800;color:${C};margin:14px 0}.st{padding:4px 12px;border-radius:20px;font-weight:700;font-size:13px;background:${paid ? '#e3f9ec' : '#fff1e0'};color:${paid ? '#0a8f4f' : '#c26a00'}}
a.b,button{display:block;width:100%;box-sizing:border-box;text-align:center;padding:14px;border:0;border-radius:12px;background:${C};color:#fff;font-size:16px;font-weight:700;text-decoration:none;margin-top:10px}
button.g{background:#eee;color:#333}small{color:#777}hr{border:0;border-top:1px solid #eee;margin:14px 0}
@media print{.noprint{display:none}body{background:#fff}.card{box-shadow:none}}</style></head><body><div class="c"><div class="card">
<div class="row"><div>${logo}<h3 style="margin:6px 0 0">${esc(r.bname)}</h3></div><span class="st">${paid ? 'PAID' : 'UNPAID'}</span></div><hr>
<small>Invoice</small><div><b>#INV-${esc(r.id)}</b> · ${new Date(r.created_at * 1000).toLocaleDateString('en-GB')}</div>
<p><small>Billed to</small><br><b>${esc(r.customer_name)}</b>${r.customer_email ? '<br>' + esc(r.customer_email) : ''}</p>
${r.note ? `<p><small>Description</small><br>${esc(r.note)}</p>` : ''}
<div class="amt">৳${esc(r.amount)}</div>
${paid ? `<small>Transaction: ${esc(r.trx_id || '-')}</small>` : `<a class="b noprint" href="${origin}/pay/${esc(r.payment_invoice)}">এখনই পেমেন্ট করুন</a>`}
<button class="g noprint" onclick="window.print()">Print / Save PDF</button></div></div></body></html>`;
}

async function publicGateway(req, env, ctx, path, method) {
  const origin = new URL(req.url).origin;
  if (path === '/api/site' && method === 'GET') {
    const st = await getSettings(env);
    return json({ ok: true, name: st.site_name || 'NF PAY', logo: st.site_logo || DEFAULT_LOGO, color: st.site_color || '#6c5ce7', apk_url: st.apk_url || '', google_client_id: env.GOOGLE_CLIENT_ID || '' });
  }
  const iv = path.match(/^\/invoice\/([\w-]+)$/);
  if (iv && method === 'GET') {
    const r = await env.DB.prepare(`SELECT i.*, b.name AS bname, b.logo, b.color, p.status, p.trx_id FROM invoices i
      JOIN brands b ON b.id = i.brand_id JOIN payments p ON p.invoice_id = i.payment_invoice WHERE i.payment_invoice = ?`).bind(iv[1]).first();
    if (!r) return new Response('Invoice not found', { status: 404 });
    return new Response(invoicePage(r, origin, (await getSettings(env)).site_logo), { headers: { 'Content-Type': 'text/html;charset=utf-8' } });
  }
  let m = path.match(/^\/pay\/([\w-]+)$/);
  if (m && method === 'GET') {
    const p = await env.DB.prepare('SELECT * FROM payments WHERE invoice_id=?').bind(m[1]).first();
    if (!p) return new Response('Invalid payment link', { status: 404 });
    return pageResponse(p, await payContext(env, p), origin, false);
  }
  if (path === '/preview' && method === 'GET') {       // brand owner's page preview (signed, 15-minute link)
    const d = await verifyJwt(new URL(req.url).searchParams.get('t') || '', env.JWT_SECRET);
    const brand = d && d.bid && await env.DB.prepare('SELECT * FROM brands WHERE id=?').bind(d.bid).first();
    if (!brand) return new Response('Preview link expired. Open Preview again from the dashboard.', { status: 403 });
    const nums = await brandWallets(env, brand.id, null);
    const page = parsePage(brand.page);
    const demo = { invoice_id: 'PREVIEW', amount: 100, status: 'pending', purpose: 'merchant' };
    const st2 = await getSettings(env);
    return pageResponse(demo, { brand, siteLogo: st2.site_logo, support: st2.support_url || '', page, gws: gwView(nums, page) }, origin, true);
  }
  m = path.match(/^\/api\/pay\/([\w-]+)\/status$/);    // light polling endpoint
  if (m && method === 'GET') {
    const p = await env.DB.prepare('SELECT status, redirect_url FROM payments WHERE invoice_id=?').bind(m[1]).first();
    if (!p) return fail('Payment not found', 404);
    return json({ ok: true, status: p.status, redirect_url: p.status === 'completed' ? p.redirect_url || null : null });
  }
  m = path.match(/^\/api\/pay\/([\w-]+)\/info$/);      // everything a custom page on YOUR site needs
  if (m && method === 'GET') {
    const p = await env.DB.prepare('SELECT * FROM payments WHERE invoice_id=?').bind(m[1]).first();
    if (!p) return fail('Payment not found', 404);
    const c = await payContext(env, p);
    return json({
      ok: true, invoice_id: p.invoice_id, status: p.status, amount: p.amount, redirect_url: p.redirect_url || null,
      brand: { name: c.brand.name, logo: logoSrc(c.brand.logo, c.siteLogo), color: HEX_RE.test(c.brand.color || '') ? c.brand.color : '#6c5ce7', dark: !!c.brand.dark },
      texts: { title: c.page.title || '', note: c.page.note || '', btn: c.page.btn || '', success: c.page.success || '' },
      gateways: p.status === 'completed' ? [] : c.gws,
    });
  }
  m = path.match(/^\/api\/pay\/([\w-]+)\/verify$/);
  if (m && method === 'POST') {
    const b = await body(req);
    const done = await env.DB.prepare(`SELECT * FROM payments WHERE invoice_id=? AND status='completed'`).bind(m[1]).first();
    if (done) {   // idempotent retry: only the same verified TrxID is accepted
      const t = String(b.trx_id || '').trim().toUpperCase();
      return t && t === String(done.trx_id || '').toUpperCase() ? json({ ok: true, already: true, redirect: done.redirect_url || null }) : fail('এই পেমেন্ট আগেই সম্পন্ন হয়েছে', 409);
    }
    const p = await env.DB.prepare(`SELECT * FROM payments WHERE invoice_id=? AND status='pending'`).bind(m[1]).first();
    if (!p) return fail('Payment not found or already completed', 404);
    const trx = String(b.trx_id || '').trim().toUpperCase();
    if (trx.length < 6) return fail('❌ ভুল Transaction ID হয়েছে। সঠিক Transaction ID দিন।');
    const requestedGateway = String(b.gateway || '').trim().toLowerCase();
    if (!GW[requestedGateway]) return fail('পেমেন্টের মাধ্যমটি আবার নির্বাচন করুন।');
    const sms = await env.DB.prepare('SELECT * FROM sms WHERE user_id=? AND trx_id=? AND incoming=1 AND used=0 AND received_at>=?').bind(p.user_id, trx, p.created_at).first();
    if (!sms) return fail('এই Transaction ID খুঁজে পাওয়া যায়নি। SMS আসার পর আবার চেষ্টা করুন।', 404);
    if (sms.gateway !== requestedGateway) return fail('এই Transaction ID নির্বাচিত পেমেন্ট মাধ্যমের সঙ্গে মিলছে না।', 422);
    if (Math.abs(+sms.amount - +p.amount) > 0.001) return fail(`FAILED — টাকা মিলছে না। আপনি ৳${p.amount} বেছেছিলেন কিন্তু ৳${sms.amount} পাঠিয়েছেন। ঠিক ৳${p.amount}-ই পাঠাতে হবে।`, 422);
    const res = await completePayment(env, ctx, p, sms, requestedGateway);
    if (res === 'expired') return fail('এই মার্চেন্টের প্ল্যানের মেয়াদ শেষ। মার্চেন্টের সাথে যোগাযোগ করুন।', 402);
    if (!res) return fail('TrxID আগেই ব্যবহার হয়েছে', 409);
    return json({ ok: true, redirect: p.redirect_url || null });
  }
  if (path === '/api/payment/create' && method === 'POST') {
    const brand = await brandAuth(req, env);
    if (!brand) return fail('Invalid API credentials', 401);
    const sub = await activeSub(env, brand.user_id);
    if (!sub) return fail('Merchant plan expired', 402);
    if (sub.tx_limit !== null && sub.tx_used >= sub.tx_limit) return fail('Transaction limit reached', 402);
    const b = await body(req);
    const amount = +b.amount;
    if (!(amount >= 1)) return fail('Invalid amount');
    if (!(await brandWallets(env, brand.id, amount)).length) return fail('No payment method is enabled for this amount (check wallet ON/OFF and min/max in Brands)', 422);
    const invoice = randomB64(12);
    await env.DB.prepare(`INSERT INTO payments (brand_id,user_id,invoice_id,order_id,amount,customer_name,customer_email,redirect_url,webhook_url,created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?)`).bind(brand.id, brand.user_id, invoice, b.order_id || null, amount, b.customer_name || null,
      b.customer_email || null, b.redirect_url || null, b.webhook_url || null, now()).run();
    return json({ ok: true, invoice_id: invoice, payment_url: `${await brandOrigin(env, brand.id, origin)}/pay/${invoice}` });
  }
  if (path === '/api/payment/verify' && method === 'POST') {
    const brand = await brandAuth(req, env);
    if (!brand) return fail('Invalid API credentials', 401);
    const b = await body(req);
    const p = await env.DB.prepare('SELECT * FROM payments WHERE invoice_id=? AND brand_id=?').bind(b.invoice_id, brand.id).first();
    if (!p) return fail('Payment not found', 404);
    return json({ ok: true, status: p.status, amount: p.amount, order_id: p.order_id, trx_id: p.trx_id, gateway: p.gateway });
  }
  // SMS app / any SMS-forwarder app posts here: {token?, sender, message}
  if ((path === '/api/device/sms' || path === '/api/device/ping') && ['POST', 'GET'].includes(method)) {
    const b = method === 'POST' ? await body(req) : {};
    const token = (req.headers.get('Authorization') || '').replace(/^Device\s+/i, '') || b.token || new URL(req.url).searchParams.get('token');
    const dev = token && await env.DB.prepare(`SELECT d.*, u.status ustatus FROM devices d JOIN users u ON u.id=d.user_id WHERE d.token=? AND d.status='active'`).bind(token).first();
    if (!dev || dev.ustatus !== 'active') return fail('Invalid or blocked device', 401);
    await env.DB.prepare('UPDATE devices SET last_seen=? WHERE id=?').bind(now(), dev.id).run();
    const planActive = !!(await activeSub(env, dev.user_id));   // expired plan: SMS is still saved, but payments are not confirmed
    if (path.endsWith('/ping')) return json({ ok: true, device: dev.name, plan_active: planActive });
    const text = String(b.message || b.body || b.text || ''), sender = String(b.sender || b.from || '');
    if (!text) return fail('Empty message');
    const x = parseSms(text), gw = detectGateway(sender), trusted = gw !== 'other';   // untrusted SMS is saved but can never confirm a payment
    const r = await env.DB.prepare(`INSERT INTO sms (user_id,device_id,sender,body,trx_id,amount,gateway,incoming,received_at) VALUES (?,?,?,?,?,?,?,?,?)`)
      .bind(dev.user_id, dev.id, sender, text, x.trx, x.amount, gw, x.incoming && trusted ? 1 : 0, now()).run();
    // Store SMS only. Never auto-complete by amount; the customer must submit
    // the exact TrxID, and gateway + exact amount are checked by /verify.
    return json({ ok: true, trusted, plan_active: planActive });
  }
  return null;
}

async function userGateway(req, env, ctx, path, method, user) {
  const sub = await activeSub(env, user.id);
  if (path === '/api/brands' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT * FROM brands WHERE user_id=? AND active=1 ORDER BY id DESC').bind(user.id).all();
    for (const b of results) b.gateways = (await env.DB.prepare('SELECT code, number, active, min_amount, max_amount FROM brand_gateways WHERE brand_id=?').bind(b.id).all()).results;
    const st = await getSettings(env);
    for (const b of results) b.subdomain = st['bsub_' + b.id] || '';
    return json({ ok: true, brands: results, limit: sub ? sub.brands : 0, base_domain: st.base_domain || '' });
  }
  if (path === '/api/brands' && method === 'POST') {
    if (!sub) return fail('Buy a plan or start the free trial first', 402);
    const n = await env.DB.prepare('SELECT COUNT(*) c FROM brands WHERE user_id=? AND active=1').bind(user.id).first('c');
    if (n >= sub.brands) return fail('Brand limit reached. Upgrade your plan.', 403);
    const b = await body(req);
    if (!b.name) return fail('Brand name required');
    await env.DB.prepare('INSERT INTO brands (user_id,name,domain,support_email,client_id,secret_key,brand_key,created_at) VALUES (?,?,?,?,?,?,?,?)')
      .bind(user.id, b.name, b.domain || '', b.support_email || '', randomB64(9), randomB64(24), randomB64(9), now()).run();
    return json({ ok: true }, 201);
  }
  let m = path.match(/^\/api\/brands\/(\d+)$/);
  if (m && method === 'DELETE') {
    const id = +m[1];
    const own = await env.DB.prepare('SELECT id FROM brands WHERE id=? AND user_id=?').bind(id, user.id).first();
    if (!own) return fail('Brand not found', 404);
    const pending = await env.DB.prepare(`SELECT COUNT(*) c FROM invoices i JOIN payments p ON p.invoice_id=i.payment_invoice
      WHERE i.brand_id=? AND p.status='pending'`).bind(id).first('c');
    if (pending) return fail('এই Brand-এ Pending Payment আছে। আগে সেগুলো শেষ হতে দিন।', 409);
    await env.DB.batch([
      env.DB.prepare('UPDATE brands SET active=0 WHERE id=? AND user_id=?').bind(id, user.id),
      env.DB.prepare('DELETE FROM settings WHERE key=?').bind('bsub_' + id),
    ]);
    return json({ ok: true, disabled: true });
  }
  m = path.match(/^\/api\/brands\/(\d+)\/gateways$/);
  if (m && method === 'PUT') {
    const b = await body(req);
    if (!GW[b.code]) return fail('Unknown gateway');
    const own = await env.DB.prepare('SELECT id FROM brands WHERE id=? AND user_id=? AND active=1').bind(+m[1], user.id).first();
    if (!own) return fail('Brand not found', 404);
    const lim = (v) => { v = +v; return Number.isFinite(v) && v > 0 ? Math.min(v, 10000000) : 0; };
    const mn = lim(b.min_amount), mx = lim(b.max_amount);
    if (mx && mx < mn) return fail('Max amount must be bigger than min amount');
    await env.DB.prepare(`INSERT INTO brand_gateways (brand_id,code,number,active,min_amount,max_amount) VALUES (?,?,?,?,?,?)
      ON CONFLICT(brand_id,code) DO UPDATE SET number=excluded.number, active=excluded.active, min_amount=excluded.min_amount, max_amount=excluded.max_amount`)
      .bind(own.id, b.code, String(b.number || '').trim().slice(0, 60), b.active === false || b.active === 0 ? 0 : 1, mn, mx).run();
    return json({ ok: true });
  }
  m = path.match(/^\/api\/brands\/(\d+)\/subdomain$/);
  if (m && method === 'PUT') {
    const b = await body(req);
    const own = await env.DB.prepare('SELECT id FROM brands WHERE id=? AND user_id=? AND active=1').bind(+m[1], user.id).first();
    if (!own) return fail('Brand not found', 404);
    const st = await getSettings(env);
    if (!st.base_domain) return fail('অ্যাডমিন এখনো মূল ডোমেইন সেট করেননি');
    const sd = String(b.subdomain || '').trim().toLowerCase();
    if (!sd) { await env.DB.prepare('DELETE FROM settings WHERE key=?').bind('bsub_' + own.id).run(); return json({ ok: true, subdomain: '' }); }
    if (!/^[a-z0-9]([a-z0-9-]{1,28})[a-z0-9]$/.test(sd)) return fail('৩-৩০ অক্ষর, শুধু a-z, 0-9 ও হাইফেন (-) চলবে');
    if (RESERVED_SUB.includes(sd)) return fail('এই নামটা ব্যবহার করা যাবে না');
    const taken = await env.DB.prepare(`SELECT key FROM settings WHERE key LIKE 'bsub_%' AND value=? AND key != ?`).bind(sd, 'bsub_' + own.id).first();
    if (taken) return fail('এই সাবডোমেইন আগেই নেওয়া হয়েছে', 409);
    await env.DB.prepare('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').bind('bsub_' + own.id, sd).run();
    return json({ ok: true, subdomain: sd, url: `https://${sd}.${st.base_domain}` });
  }
  m = path.match(/^\/api\/brands\/(\d+)\/theme$/);
  if (m && method === 'PUT') {
    const b = await body(req);
    const own = await env.DB.prepare('SELECT id FROM brands WHERE id=? AND user_id=? AND active=1').bind(+m[1], user.id).first();
    if (!own) return fail('Brand not found', 404);
    if (b.color && !HEX_RE.test(b.color)) return fail('Bad color');
    if (b.logo && !LOGO_RE.test(b.logo)) return fail('Logo invalid or too large');
    if ('color' in b || 'dark' in b) await env.DB.prepare('UPDATE brands SET color=?, dark=? WHERE id=?').bind(b.color || '#6c5ce7', b.dark ? 1 : 0, own.id).run();
    if ('logo' in b) await env.DB.prepare('UPDATE brands SET logo=? WHERE id=?').bind(b.logo || '', own.id).run();
    if ('page' in b) {
      try { await env.DB.prepare('UPDATE brands SET page=? WHERE id=?').bind(JSON.stringify(cleanPage(b.page)), own.id).run(); }
      catch (e) { return fail('ডাটাবেসে page কলাম নেই। D1 Console-এ schema_update2.sql চালান।'); }
    }
    return json({ ok: true });
  }
  m = path.match(/^\/api\/brands\/(\d+)\/preview$/);
  if (m && method === 'GET') {
    const own = await env.DB.prepare('SELECT id FROM brands WHERE id=? AND user_id=? AND active=1').bind(+m[1], user.id).first();
    if (!own) return fail('Brand not found', 404);
    return json({ ok: true, url: `${new URL(req.url).origin}/preview?t=${await signJwt({ bid: own.id, exp: now() + 900 }, env.JWT_SECRET)}` });
  }
  if (path === '/api/invoices' && method === 'GET') {
    const { results } = await env.DB.prepare(`SELECT i.id, i.brand_id, i.customer_name, i.customer_email, i.note, i.amount, i.payment_invoice, i.created_at, p.status, p.trx_id, p.gateway
      FROM invoices i LEFT JOIN payments p ON p.invoice_id = i.payment_invoice WHERE i.user_id = ? ORDER BY i.id DESC LIMIT 100`).bind(user.id).all();
    return json({ ok: true, invoices: results, base: new URL(req.url).origin });
  }
  if (path === '/api/invoices' && method === 'POST') {
    if (!sub) return fail('Buy a plan or start the free trial first', 402);
    const b = await body(req);
    const amount = +b.amount;
    const brand = await env.DB.prepare('SELECT id FROM brands WHERE id=? AND user_id=? AND active=1').bind(+b.brand_id, user.id).first();
    if (!brand) return fail('Select a brand');
    if (!(amount >= 1)) return fail('Invalid amount');
    if (!String(b.customer_name || '').trim()) return fail('Customer name required');
    if (!(await brandWallets(env, brand.id, amount)).length) return fail('এই টাকার জন্য কোনো ওয়ালেট চালু নেই। Brands থেকে ওয়ালেট ON করুন বা Min/Max ঠিক করুন।', 422);
    const inv = randomB64(12);
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO payments (brand_id,user_id,invoice_id,order_id,amount,customer_name,customer_email,created_at) VALUES (?,?,?,?,?,?,?,?)`)
        .bind(brand.id, user.id, inv, 'INV', amount, b.customer_name, b.customer_email || null, now()),
      env.DB.prepare(`INSERT INTO invoices (user_id,brand_id,customer_name,customer_email,note,amount,payment_invoice,created_at) VALUES (?,?,?,?,?,?,?,?)`)
        .bind(user.id, brand.id, b.customer_name, b.customer_email || '', b.note || '', amount, inv, now()),
    ]);
    return json({ ok: true, invoice_url: `${await brandOrigin(env, brand.id, new URL(req.url).origin)}/invoice/${inv}` }, 201);
  }
  m = path.match(/^\/api\/invoices\/(\d+)$/);
  if (m && method === 'DELETE') {
    const i = await env.DB.prepare(`SELECT i.payment_invoice, p.status FROM invoices i JOIN payments p ON p.invoice_id = i.payment_invoice WHERE i.id=? AND i.user_id=?`).bind(+m[1], user.id).first();
    if (!i) return fail('Not found', 404);
    if (i.status === 'completed') return fail('Paid invoice cannot be deleted', 409);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM invoices WHERE id=? AND user_id=?').bind(+m[1], user.id),
      env.DB.prepare(`DELETE FROM payments WHERE invoice_id=? AND status='pending'`).bind(i.payment_invoice),
    ]);
    return json({ ok: true });
  }
  if (path === '/api/devices' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT id,name,token,last_seen,status FROM devices WHERE user_id=? ORDER BY id DESC').bind(user.id).all();
    return json({ ok: true, devices: results, limit: sub ? sub.devices : 0 });
  }
  if (path === '/api/devices' && method === 'POST') {
    if (!sub) return fail('Buy a plan or start the free trial first', 402);
    const n = await env.DB.prepare('SELECT COUNT(*) c FROM devices WHERE user_id=?').bind(user.id).first('c');
    if (n >= sub.devices) return fail('Device limit reached. Upgrade your plan.', 403);
    const b = await body(req);
    await env.DB.prepare('INSERT INTO devices (user_id,name,token,created_at) VALUES (?,?,?,?)').bind(user.id, b.name || 'My phone', randomB64(24), now()).run();
    return json({ ok: true }, 201);
  }
  m = path.match(/^\/api\/devices\/(\d+)$/);
  if (m && method === 'DELETE') {
    await env.DB.prepare('DELETE FROM devices WHERE id=? AND user_id=?').bind(+m[1], user.id).run();
    return json({ ok: true });
  }
  if (path === '/api/sms' && method === 'POST') {            // manual add from the website: works like a received SMS
    const b = await body(req);
    const text = String(b.message || '').trim();
    if (!text) return fail('SMS পেস্ট করুন');
    const gwSender = { bkash: 'bKash', nagad: 'NAGAD', rocket: '16216', upay: 'Upay' }[String(b.gateway || '').toLowerCase()];
    if (!gwSender) return fail('ওয়ালেট বেছে নিন');
    const x = parseSms(text), gw = detectGateway(gwSender);
    if (!x.trx || !x.amount) return fail('এই SMS থেকে TrxID বা টাকা পড়া যায়নি। পুরো SMS টা কপি করে দিন।');
    if (!x.incoming) return fail('এটা টাকা পাওয়ার SMS নয়');
    if (await env.DB.prepare('SELECT 1 FROM sms WHERE user_id=? AND trx_id=?').bind(user.id, x.trx).first()) return fail('এই TrxID আগেই যোগ করা আছে', 409);
    const dev = await env.DB.prepare('SELECT id FROM devices WHERE user_id=? ORDER BY id LIMIT 1').bind(user.id).first();
    const r = await env.DB.prepare(`INSERT INTO sms (user_id,device_id,sender,body,trx_id,amount,gateway,incoming,received_at) VALUES (?,?,?,?,?,?,?,?,?)`)
      .bind(user.id, dev ? dev.id : null, gwSender, text, x.trx, x.amount, gw, 1, now()).run();
    // Manual SMS import also only stores the SMS; the customer must submit
    // the exact TrxID on the invoice page before any payment is completed.
    return json({ ok: true, matched: false });
  }
  if (path === '/api/sms' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT id,sender,body,trx_id,amount,gateway,used,received_at FROM sms WHERE user_id=? ORDER BY id DESC LIMIT 100').bind(user.id).all();
    return json({ ok: true, sms: results });
  }
  if (path === '/api/dashboard' && method === 'GET') {        // numbers for the home page cards + 7-day chart
    const tot = await env.DB.prepare(`SELECT status, COUNT(*) c, COALESCE(SUM(amount),0) s FROM payments WHERE user_id=? AND purpose='merchant' GROUP BY status`).bind(user.id).all();
    const days = await env.DB.prepare(`SELECT date(created_at,'unixepoch','+6 hours') d, status, COUNT(*) c FROM payments WHERE user_id=? AND purpose='merchant' AND created_at>? GROUP BY d, status`).bind(user.id, now() - 8 * 86400).all();
    return json({ ok: true, totals: tot.results, days: days.results });
  }
  if (path === '/api/transactions' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT invoice_id,order_id,amount,gateway,trx_id,status,customer_name,created_at FROM payments WHERE user_id=? AND purpose=\'merchant\' ORDER BY id DESC LIMIT 100').bind(user.id).all();
    return json({ ok: true, transactions: results });
  }
  return null;
}

// ---------- step 3: platform purchases, wallet, tickets, referral ----------
async function platformPayment(env, req, user, purpose, amount, planId) {
  const admin = await env.DB.prepare(`SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1`).first();
  if (!admin) throw new Error('No admin configured');
  const invoice = randomB64(12);
  await env.DB.prepare(`INSERT INTO payments (brand_id,user_id,invoice_id,amount,purpose,plan_id,buyer_id,customer_name,redirect_url,created_at)
    VALUES (0,?,?,?,?,?,?,?,?,?)`).bind(admin.id, invoice, amount, purpose, planId || null, user.id, user.first_name, req.headers.get('Origin') || null, now()).run();
  return json({ ok: true, payment_url: `${new URL(req.url).origin}/pay/${invoice}` });
}

async function platformApi(req, env, path, method, user) {
  let m = path.match(/^\/api\/plans\/(\d+)\/buy$/);
  if (m && method === 'POST') {
    const b = await body(req);
    const plan = await env.DB.prepare('SELECT * FROM plans WHERE id=? AND active=1').bind(+m[1]).first();
    if (!plan) return fail('Plan not found', 404);
    if (b.use_balance) {
      const r = await env.DB.prepare('UPDATE users SET balance = balance - ? WHERE id=? AND balance >= ?').bind(plan.price, user.id, plan.price).run();
      if (!r.meta.changes) return fail('ব্যালেন্স যথেষ্ট নয়');
      await grantPlan(env, user.id, plan.id);
      return json({ ok: true, activated: true });
    }
    return platformPayment(env, req, user, 'plan', plan.price, plan.id);
  }
  if (path === '/api/funds' && method === 'POST') {
    const b = await body(req);
    if (!(+b.amount >= 1)) return fail('Invalid amount');
    return platformPayment(env, req, user, 'fund', +b.amount, null);
  }
  if (path === '/api/tickets' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT * FROM tickets WHERE user_id=? ORDER BY id DESC').bind(user.id).all();
    return json({ ok: true, tickets: results });
  }
  if (path === '/api/tickets' && method === 'POST') {
    const b = await body(req);
    if (!b.description || b.description.length < 10) return fail('Description must be at least 10 characters');
    await env.DB.prepare('INSERT INTO tickets (user_id,subject,trx_id,description,created_at) VALUES (?,?,?,?,?)')
      .bind(user.id, b.subject || 'Payment', b.trx_id || '', b.description, now()).run();
    return json({ ok: true }, 201);
  }
  if (path === '/api/referral' && method === 'GET') {
    const c = await env.DB.prepare('SELECT COUNT(*) c FROM users WHERE referred_by=?').bind(user.id).first('c');
    return json({ ok: true, ref_code: user.ref_code, count: c });
  }
  if (user.role === 'admin' && path === '/api/admin/tickets' && method === 'GET') {
    const { results } = await env.DB.prepare(`SELECT t.*, u.email FROM tickets t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 100`).all();
    return json({ ok: true, tickets: results });
  }
  m = path.match(/^\/api\/admin\/tickets\/(\d+)$/);
  if (user.role === 'admin' && m && method === 'PUT') {
    const b = await body(req);
    await env.DB.prepare('UPDATE tickets SET status=? WHERE id=?').bind(b.status === 'open' ? 'open' : 'closed', +m[1]).run();
    return json({ ok: true });
  }
  return null;
}

// ---------- router ----------
export default {
  async fetch(req, env, ctx) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    // Subdomain safety: a name under your own domain that is NOT the dashboard ('nfpay') and NOT a brand's subdomain
    // (e.g. www, blog) goes straight to your normal website, so the wildcard route never breaks it.
    {
      const host = new URL(req.url).hostname.toLowerCase();
      try {
        const st0 = await getSettings(env);
        const base = st0.base_domain;
        if (base && host.endsWith('.' + base)) {
          const label = host.slice(0, -(base.length + 1));
          const isBrand = Object.keys(st0).some((k) => k.startsWith('bsub_') && st0[k] === label);
          if (label !== 'nfpay' && !isBrand) return fetch(req);
        }
      } catch (e) { /* settings unreadable: carry on normally */ }
    }
    const { pathname: path } = new URL(req.url);
    const method = req.method;
    try {
      if (path === '/api/auth/signup' && method === 'POST') return await signup(req, env);
      if (path === '/api/auth/login' && method === 'POST') return await login(req, env);
      if (path === '/api/auth/google' && method === 'POST') return await googleLogin(req, env);
      if (path === '/api/plans' && method === 'GET') return await listPlans(env);
      // master switch (Admin -> System ON/OFF): when OFF every service stops, incl. auto payment, SMS matching, checkout pages.
      // Login, /api/site and the admin panel keep working so the admin can switch it back ON.
      let sysOff = false;
      try { sysOff = (await getSettings(env)).system_on === '0'; } catch (e) { /* settings unreadable: treat as ON */ }
      const OFF_MSG = 'সিস্টেম এখন বন্ধ আছে। কিছুক্ষণ পরে আবার চেষ্টা করুন।';
      if (sysOff && path !== '/api/site' && path !== '/api/plans') {
        if (/^\/(pay|invoice)\/|^\/preview$/.test(path)) return new Response(OFF_MSG, { status: 503, headers: { 'Content-Type': 'text/plain;charset=utf-8' } });
        if (/^\/api\/(pay|payment|device)\//.test(path)) return fail(OFF_MSG, 503);
      }
      const pg = await publicGateway(req, env, ctx, path, method);
      if (pg) return pg;

      const user = await authUser(req, env);
      if (!user) return fail('Unauthorized', 401);
      if (sysOff && !(path === '/api/me' && method === 'GET') && !(user.role === 'admin' && path.startsWith('/api/admin/'))) return fail(OFF_MSG, 503);

      if (path === '/api/me' && method === 'GET') return json({ ok: true, user: publicUser(user), subscription: await activeSub(env, user.id), system_off: sysOff });
      if (path === '/api/me' && method === 'PUT') return await updateProfile(req, env, user);
      if (path === '/api/me/password' && method === 'POST') return await changePassword(req, env, user);
      if (path === '/api/my-plans' && method === 'GET') return await myPlans(env, user);
      if (path === '/api/trial/start' && method === 'POST') return await startTrial(env, user);

      const ug = await userGateway(req, env, ctx, path, method, user);
      if (ug) return ug;
      const pp = await platformApi(req, env, path, method, user);
      if (pp) return pp;

      if (path.startsWith('/api/admin/')) {
        if (user.role !== 'admin') return fail('Admin only', 403);
        return await admin(req, env, path, method, user);
      }
      return fail('Not found', 404);
    } catch (e) {
      return fail('Server error: ' + e.message, 500);
    }
  },
};
