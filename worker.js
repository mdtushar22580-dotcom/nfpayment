const DB_URL = 'https://nf-panel-sell-default-rtdb.asia-southeast1.firebasedatabase.app';
// Firebase web key ab code e nei: Secret FIREBASE_WEB_KEY theke ashe
const KM_BASE = 'https://keymanager.shop/api.php';
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type'
};
const enc = new TextEncoder();

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json', ...CORS } });
}
function fail(msg, status = 400) { return json({ ok: false, error: msg }, status); }
function b64(buf) {
  const u8 = new Uint8Array(buf); let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}
function b64s(str) { return b64(enc.encode(str)); }
function rid(p) { return p + Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36); }
function nowStr() { return new Date().toLocaleString('en-GB', { timeZone: 'Asia/Dhaka' }); }
function stockSlug(s) { return String(s || '').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_|_$/g, '') || 'plan'; }
function safeReturn(u) {
  try {
    const x = new URL(String(u));
    if (x.protocol === 'https:' || x.hostname === 'localhost') return x.origin + x.pathname;
  } catch (e) {}
  return '';
}

/* ---------- Firebase ---------- */
let tok = { t: '', exp: 0 };
async function fbToken(env) {
  if (tok.t && Date.now() < tok.exp) return tok.t;
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  const now = Math.floor(Date.now() / 1000);
  const head = b64s(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64s(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600
  }));
  const der = Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----/g, '').replace(/\s/g, '')), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der.buffer, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = b64(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(head + '.' + claim)));
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=' + head + '.' + claim + '.' + sig
  });
  const j = await r.json();
  if (!j.access_token) throw new Error('firebase token fail');
  tok = { t: j.access_token, exp: Date.now() + 50 * 60 * 1000 };
  return tok.t;
}
async function dbGet(env, path) {
  const t = await fbToken(env);
  const r = await fetch(`${DB_URL}/${path}.json?access_token=${t}`, { headers: { 'X-Firebase-ETag': 'true' } });
  return { value: await r.json(), etag: r.headers.get('ETag') };
}
async function dbPut(env, path, data, etag) {
  const t = await fbToken(env);
  const h = { 'Content-Type': 'application/json' };
  if (etag) h['if-match'] = etag;
  const r = await fetch(`${DB_URL}/${path}.json?access_token=${t}`, { method: 'PUT', headers: h, body: JSON.stringify(data) });
  return r.status;
}
async function dbPush(env, path, data) {
  const t = await fbToken(env);
  await fetch(`${DB_URL}/${path}.json?access_token=${t}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
}
// atomic: fn returns new value; undefined = cancel
async function fbTxn(env, path, fn) {
  for (let i = 0; i < 4; i++) {
    const { value, etag } = await dbGet(env, path);
    const next = fn(value);
    if (next === undefined) return { ok: false, value };
    if ((await dbPut(env, path, next, etag)) === 200) return { ok: true, value: next };
  }
  return { ok: false, value: null };
}
async function verifyUser(env, idToken) {
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + env.FIREBASE_WEB_KEY, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ idToken })
  });
  const j = await r.json();
  const u = j.users && j.users[0];
  if (!u) return null;
  return { uid: u.localId, email: u.email || '', name: u.displayName || (u.email || '').split('@')[0] || 'User' };
}
async function isBlocked(env, uid) {
  if ((await dbGet(env, 'appData/nfpb_maint_v1')).value?.enabled === true) return 'Website maintenance চলছে';
  if ((await dbGet(env, 'bans/' + uid)).value) return 'Account বন্ধ আছে';
  return '';
}

/* ---------- Stock + Keymanager ---------- */
// plan naam: space, underscore, dash, letter case sob ignore kore match hobe (1 Hours = 1_HOURS = 1-hours)
function normPlan(s) { return String(s || '').toLowerCase().replace(/[^a-z0-9]/g, ''); }
async function popStock(env, pid, plan) {
  const want = normPlan(plan);
  const node = (await dbGet(env, 'stock/' + pid)).value || {};
  const exact = stockSlug(plan);
  const matches = Object.keys(node).filter((k) => normPlan(k) === want);
  const order = [exact, ...matches.filter((s) => s !== exact)];
  for (const sl of order) {
    const k = await popSlug(env, pid, sl);
    if (k) return k;
  }
  return null;
}
async function popSlug(env, pid, slug) {
  let key = null;
  const r = await fbTxn(env, 'stock/' + pid + '/' + slug, (v) => {
    key = null;
    if (!v || typeof v !== 'object') return undefined;
    const ks = Object.keys(v); if (!ks.length) return undefined;
    key = String(v[ks[0]]);
    const n = { ...v }; delete n[ks[0]];
    return Object.keys(n).length ? n : null;
  });
  return r.ok ? key : null;
}
async function putBackStock(env, pid, plan, key) {
  await fbTxn(env, 'stock/' + pid + '/' + stockSlug(plan), (v) =>
    ({ ...(v && typeof v === 'object' ? v : {}), ['r' + Date.now()]: key }));
}
async function kmGenerate(env, planId) {
  try {
    const r = await fetch(KM_BASE + '?action=generate_key', {
      method: 'POST',
      headers: { 'X-API-Token': env.KEYMANAGER_API_KEY, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ plan_id: String(planId), quantity: '1' })
    });
    const raw = await r.text();
    let j = null; try { j = JSON.parse(raw); } catch (e) {}
    const key = j ? (j.key || j.license || j.license_key || (j.data && (j.data.key || j.data.license)) || (Array.isArray(j.keys) && j.keys[0]) || null) : null;
    if (key) return { ok: true, key: String(key) };
    console.log('keymanager fail: ' + raw.slice(0, 300));
    return { ok: false, error: raw.slice(0, 120) };
  } catch (e) { return { ok: false, error: 'keymanager error' }; }
}
/* ---------- Supplier: Keymanager + TMPanel ---------- */
const TM_BASE = 'https://tmpanel.shop/api.php';

async function getSupCfg(env) {
  const s = (await dbGet(env, 'appData/nfpb_sup_v1')).value || {};
  return { km: s.km !== false, tm: s.tm !== false, order: s.order === 'tm' ? 'tm' : 'km' };
}

async function tmGenerate(env, planId) {
  try {
    const url = TM_BASE + '?action=generate_key&api_key=' + encodeURIComponent(env.TMPANEL_API_KEY || '') +
      '&plan_id=' + encodeURIComponent(planId) + '&quantity=1';
    const r = await fetch(url, { method: 'POST' });
    const raw = await r.text();
    let j = null; try { j = JSON.parse(raw); } catch (e) {}
    let key = null;
    if (j && j.ok) {
      const d = j.data || {};
      key = (Array.isArray(d.keys) && d.keys[0]) || d.key || (Array.isArray(d.codes) && d.codes[0]) || null;
    }
    if (key) return { ok: true, key: String(key) };
    console.log('tmpanel fail: ' + raw.slice(0, 300));
    return { ok: false, error: (j && j.error) || raw.slice(0, 120) };
  } catch (e) {
    return { ok: false, error: 'tmpanel error' };
  }
}

// 1) prothome stock, 2) admin er priority onujayi KM / TMPanel (per-plan ON/OFF + ID)
async function deliverKey(env, pid, plan, kmid, dbg, planId) {
  const d = dbg || {};
  const pidKey = planId ? 'id_' + String(planId).replace(/[^A-Za-z0-9]/g, '') : '';
  if (pidKey) {
    d.idPath = 'stock/' + pid + '/' + pidKey;
    const byId = await popSlug(env, pid, pidKey);
    if (byId) return byId;
  }
  d.stockPath = 'stock/' + pid + '/' + stockSlug(plan);
  d.stockHad = !!Object.keys(((await dbGet(env, d.stockPath)).value) || {}).length;
  let key = await popStock(env, pid, plan);
  if (key) return key;

  const cfg = await getSupCfg(env);
  const rec = (await dbGet(env, 'appData/nfpb_supids_v1/' + pid + '/' + plan)).value || {};
  const kmId = rec.kmId || kmid || '';
  const kmOn = cfg.km && rec.km !== false && !!kmId;
  const tmId = rec.tmId || '';
  const tmOn = cfg.tm && rec.tm !== false && !!tmId;
  d.kmOn = kmOn; d.tmOn = tmOn;
  const tries = cfg.order === 'tm' ? ['tm', 'km'] : ['km', 'tm'];

  for (const s of tries) {
    if (s === 'km' && kmOn) {
      const r = await kmGenerate(env, kmId);
      if (r.ok) return r.key;
    }
    if (s === 'tm' && tmOn) {
      const r = await tmGenerate(env, tmId);
      if (r.ok) return r.key;
    }
  }
  return null;
}

/* ---------- NF Pay (keys Worker secret e thakbe, browser e na) ---------- */
const NFPAY_BASE = 'https://nfpay.mdazizul22580.workers.dev';

// Same account er Worker ke workers.dev URL diye call korle error 1042 ashe.
// Tai Service Binding (env.NFPAY_SVC) thakle seta use hoy, na thakle normal fetch.
function nfFetch(env, path, init) {
  if (env.NFPAY_SVC) return env.NFPAY_SVC.fetch(NFPAY_BASE + path, init);
  if (NFPAY_BASE.indexOf('workers.dev') > -1) throw new Error('NFPAY_SVC binding nai: nfpanelpay Worker > Settings > Bindings e Service binding (NFPAY_SVC -> nfpay) add kore Deploy koro');
  return fetch(NFPAY_BASE + path, init);
}

function nfHeaders(env) {
  return {
    'Content-Type': 'application/json',
    'X-Client-ID': env.NFPAY_CLIENT_ID || '',
    'X-Secret-Key': env.NFPAY_SECRET_KEY || '',
    'X-Brand-Key': env.NFPAY_BRAND_KEY || ''
  };
}

// create payment -> payment_url e customer ke pathao
async function upCreate(env, o) {
  const r = await nfFetch(env, '/api/payment/create', {
    method: 'POST',
    headers: nfHeaders(env),
    body: JSON.stringify({
      amount: Number(o.amount),
      order_id: o.metadata.ref,
      customer_name: o.name || 'Customer',
      customer_email: o.email,
      redirect_url: o.redirect_url,
      webhook_url: o.webhook_url
    })
  });
  const txt = await r.text().catch(() => '');
  let j = null; try { j = JSON.parse(txt); } catch (e) {}
  if (!j) throw new Error('NFPay HTTP ' + r.status + ': ' + (txt.replace(/\s+/g, ' ').slice(0, 110) || 'empty response'));
  if (!j.ok || !j.payment_url) throw new Error('NFPay HTTP ' + r.status + ': ' + String(j.error || j.message || JSON.stringify(j)).slice(0, 110));
  return { url: j.payment_url, invoice: j.invoice_id || '' };
}

// verify -> status "completed" hole-i paid
async function upVerify(env, invoice) {
  const r = await nfFetch(env, '/api/payment/verify', {
    method: 'POST',
    headers: nfHeaders(env),
    body: JSON.stringify({ invoice_id: invoice })
  });
  return r.json().catch(() => null);
}

function b64url(buf) {
  const u8 = new Uint8Array(buf); let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

// X-NF-Signature = base64url(HMAC-SHA256(raw body, Secret Key))
async function verifyNfSig(env, rawBody, sig) {
  if (!sig || !env.NFPAY_SECRET_KEY) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(env.NFPAY_SECRET_KEY), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = b64url(await crypto.subtle.sign('HMAC', key, enc.encode(rawBody)));
  return mac === sig;
}

/* ---------- Payment completion (idempotent) ---------- */
async function completePayment(env, invoice) {
  const v = await upVerify(env, invoice);
  if (!v || String(v.status).toLowerCase() !== 'completed') return { done: false, status: v && v.status };
  const ref = v.order_id || (v.metadata && v.metadata.ref);
  if (!ref) return { done: false, status: 'NO_REF' };
  const ap = (await dbGet(env, 'autoPay/' + ref)).value;
  if (!ap) return { done: false, status: 'UNKNOWN_REF' };
  if (ap.state === 'done' || ap.state === 'done_refund') return { done: true, already: true, kind: ap.kind };

  const paid = Number(v.amount) || 0, due = Number(ap.amount) || 0;
  if (paid + 0.01 < due) {
    await dbPut(env, 'autoPay/' + ref + '/state', 'amount_mismatch');
    return { done: false, status: 'AMOUNT_MISMATCH' };
  }
  const lock = await fbTxn(env, 'autoPay/' + ref + '/state', (s) =>
    (s === 'created' || s === 'error' || s === 'failed') ? 'processing' : undefined);
  if (!lock.ok) return { done: true, already: true, kind: ap.kind };

  if (ap.kind === 'deposit') {
    await fbTxn(env, 'balances/' + ap.uid, (b) => (Number(b) || 0) + due);
    await dbPut(env, 'deposits/' + ap.uid + '/' + ap.depId + '/status', 'COMPLETED');
    await dbPut(env, 'autoPay/' + ref + '/state', 'done');
    await dbPush(env, 'balanceLogs', {
      uid: ap.uid, name: ap.name || '', email: ap.email || '', type: 'deposit',
      amount: due, note: 'Deposit ' + ap.depId + ' · UddoktaPay', date: nowStr(), at: Date.now()
    });
    return { done: true, kind: 'deposit' };
  }

  const key = await deliverKey(env, ap.product, ap.planName, ap.kmid, undefined, ap.planId);
  if (key) {
    const oid2 = rid('O');
    await dbPut(env, 'orders/' + ap.uid + '/' + oid2, {
      id: oid2, uid: ap.uid, productId: ap.product || '', product: ap.product || '', plan: ap.planName || '', price: due,
      key, status: 'COMPLETED', method: 'UddoktaPay', createdAt: Date.now(), date: nowStr()
    });
    if (ap.promo) await dbPut(env, 'users/' + ap.uid + '/promoUsed/' + ap.promo, true);
    await dbPut(env, 'autoPay/' + ref + '/state', 'done');
    return { done: true, kind: 'order', delivered: true };
  }
  // key na pele taka balance e ferot
  await fbTxn(env, 'balances/' + ap.uid, (b) => (Number(b) || 0) + due);
  await dbPut(env, 'orders/' + ap.uid + '/' + rid('O'), {
    uid: ap.uid, name: ap.planName || '', price: due, status: 'REFUNDED',
    reason: 'Stock out', method: 'UddoktaPay', createdAt: Date.now(), date: nowStr()
  });
  await dbPut(env, 'autoPay/' + ref + '/state', 'done_refund');
  return { done: true, kind: 'order', delivered: false, refunded: true };
}

/* ---------- Routes ---------- */
// Pay with Balance
/* ---------- Promo (server-side check) ---------- */
async function promoCheck(env, uid, code, pid, base) {
  const c = String(code || '').trim().toUpperCase();
  if (!c || !/^[A-Z0-9_-]{1,40}$/.test(c)) return 0;
  if (!(Number(base) > 10)) return 0;                       // 10 taka plan e coupon kaj korbe na
  const p = (await dbGet(env, 'appData/nfpb_promos_v1/' + c)).value;
  if (!p || Number(p.expiresAt) < Date.now()) return 0;
  if (p.scope && p.scope !== 'ALL' && String(p.scope) !== String(pid)) return 0;
  const used = (await dbGet(env, 'users/' + uid + '/promoUsed/' + c)).value;
  if (used) return 0;
  return Math.min(99, Math.max(0, Number(p.pct) || 0));
}

async function routeStockBuy(req, env) {
  const b = await req.json().catch(() => ({}));
  const user = await verifyUser(env, b.idToken);
  if (!user) return fail('Login করো', 401);
  const blocked = await isBlocked(env, user.uid);
  if (blocked) return fail(blocked, 403);
  let pid = String(b.productId || ''), plan = String(b.planName || ''), price = Number(b.price);
  const _pct1 = await promoCheck(env, user.uid, b.promo, pid, price);
  const _promo1 = _pct1 ? String(b.promo).trim().toUpperCase() : '';
  if (_pct1) price = Math.max(1, Math.round(price * (100 - _pct1) / 100));
  if (!pid || !plan || !(price > 0)) return fail('Product/plan/price নেই');
  const bal = Number((await dbGet(env, 'balances/' + user.uid)).value) || 0;
  if (bal < price) return fail('Balance যথেষ্ট নেই', 402);

  const dbg = {};
  const key = await deliverKey(env, pid, plan, b.kmid, dbg, String(b.planId || ''));
  if (!key) return fail('Stock out [' + dbg.stockPath + ': ' + (dbg.stockHad ? 'stock ache' : 'stock khali') + '; KM ' + (dbg.kmOn ? 'on' : 'off/ID nai') + '; TM ' + (dbg.tmOn ? 'on' : 'off/ID nai') + ']', 409);

  const debit = await fbTxn(env, 'balances/' + user.uid, (c) => {
    const x = Number(c) || 0; return x - price < 0 ? undefined : x - price;
  });
  if (!debit.ok) {
    await putBackStock(env, pid, plan, key);
    return fail('Balance যথেষ্ট নেই', 402);
  }
  const oid = rid('O');
  await dbPut(env, 'orders/' + user.uid + '/' + oid, {
    id: oid, uid: user.uid, productId: pid, product: String(b.productName || ''), plan: plan, price,
    key, status: 'COMPLETED', method: 'Balance', createdAt: Date.now(), date: nowStr()
  });
  if (_promo1) await dbPut(env, 'users/' + user.uid + '/promoUsed/' + _promo1, true);
  return json({ ok: true, orderId: oid, key });
}

// Add Money (Auto)
async function routeDepositCreate(req, env) {
  const b = await req.json().catch(() => ({}));
  const user = await verifyUser(env, b.idToken);
  if (!user) return fail('Login করো', 401);
  const blocked = await isBlocked(env, user.uid);
  if (blocked) return fail(blocked, 403);
  const amount = Math.floor(Number(b.amount));
  if (!Number.isFinite(amount) || amount < 10 || amount > 50000) return fail('Amount ৳10 থেকে ৳50000 এর মধ্যে দাও');
  const ret = safeReturn(b.returnUrl);
  if (!ret) return fail('Return URL ঠিক নেই');
  const ref = rid('AP'), depId = rid('DEP'), origin = new URL(req.url).origin;
  await dbPut(env, 'autoPay/' + ref, {
    ref, kind: 'deposit', uid: user.uid, name: user.name, email: user.email, amount, depId,
    returnUrl: ret, state: 'created', createdAt: Date.now()
  });
  await dbPut(env, 'deposits/' + user.uid + '/' + depId, {
    id: depId, uid: user.uid, method: 'UddoktaPay', amount, trx: '', status: 'PENDING', createdAt: Date.now(), date: nowStr()
  });
  let up;
  try {
    up = await upCreate(env, {
      name: user.name, email: user.email || user.uid + '@nfpanel.app', amount, metadata: { ref },
      redirect_url: origin + '/return/' + ref, cancel_url: ret + '?pay=cancel', webhook_url: origin + '/webhook'
    });
  } catch (e) {
    await dbPut(env, 'deposits/' + user.uid + '/' + depId + '/status', 'DECLINED');
    await dbPut(env, 'autoPay/' + ref + '/state', 'failed');
    throw e;
  }
  await dbPut(env, 'autoPay/' + ref + '/invoice', up.invoice);
  return json({ ok: true, url: up.url });
}

// Auto Pay plan kena
async function routeOrderCreate(req, env) {
  const b = await req.json().catch(() => ({}));
  const user = await verifyUser(env, b.idToken);
  if (!user) return fail('Login করো', 401);
  const blocked = await isBlocked(env, user.uid);
  if (blocked) return fail(blocked, 403);
  let price = Number(b.clientPrice);
  const _pid2 = String(b.productId || '');
  const _pct2 = await promoCheck(env, user.uid, b.promo, _pid2, price);
  const _promo2 = _pct2 ? String(b.promo).trim().toUpperCase() : '';
  if (_pct2) price = Math.max(1, Math.round(price * (100 - _pct2) / 100));
  if (!price || price <= 0) return fail('Price নেই');
  const ret = safeReturn(b.returnUrl);
  if (!ret) return fail('Return URL ঠিক নেই');
  const buyer = String(b.buyer || user.name).trim();
  const ref = rid('AP'), origin = new URL(req.url).origin;
  await dbPut(env, 'autoPay/' + ref, {
    ref, kind: 'order', uid: user.uid, name: buyer, email: user.email, amount: price, promo: _promo2,
    product: String(b.productId || ''), planName: String(b.planName || ''),
    kmid: b.kmid ? String(b.kmid) : '', planId: String(b.planId || ''), phone: String(b.phone || ''),
    returnUrl: ret, state: 'created', createdAt: Date.now()
  });
  const up = await upCreate(env, {
    name: buyer, email: user.email || user.uid + '@nfpanel.app', amount: price, metadata: { ref },
    redirect_url: origin + '/return/' + ref, cancel_url: ret + '?pay=cancel', webhook_url: origin + '/webhook'
  });
  await dbPut(env, 'autoPay/' + ref + '/invoice', up.invoice);
  return json({ ok: true, url: up.url });
}

// NF Pay webhook: signature check ar tarpor payment verify
async function routeWebhook(req, env) {
  const raw = await req.text();
  const sig = req.headers.get('X-NF-Signature') || req.headers.get('x-nf-signature');
  if (!(await verifyNfSig(env, raw, sig))) return new Response('forbidden', { status: 403 });
  let b = {}; try { b = JSON.parse(raw); } catch (e) {}
  if (!b.invoice_id) return new Response('no invoice', { status: 400 });
  try {
    await completePayment(env, b.invoice_id);
    return new Response('ok');
  } catch (e) {
    return new Response('retry', { status: 500 });
  }
}

// Payment er por user ke site e phere pathay
async function routeReturn(req, env, ref) {
  const u = new URL(req.url);
  const ap = (await dbGet(env, 'autoPay/' + ref)).value;
  const back = (ap && ap.returnUrl) || '';
  if (!back) return new Response('Payment received. Site e phire jao.', { status: 200 });
  let q = '?pay=pending';
  const invoice = u.searchParams.get('invoice_id') || (ap && ap.invoice) || '';
  if (invoice) {
    try {
      const r = await completePayment(env, invoice);
      if (r.done) q = '?pay=success&k=' + (r.kind || '');
      else if (r.status && r.status !== 'PENDING') q = '?pay=failed';
    } catch (e) { q = '?pay=pending'; }
  }
  return Response.redirect(back + q, 302);
}

/* ---------- Router ---------- */
/* ---------- Key reset (Keymanager reset_key) ---------- */
async function routeKeyReset(req, env) {
  const b = await req.json().catch(() => ({}));
  const user = await verifyUser(env, b.idToken);
  if (!user) return fail('Login koro', 401);
  const blocked = await isBlocked(env, user.uid);
  if (blocked) return fail(blocked, 403);
  const key = String(b.key || '').trim();
  if (!key || key.length > 200) return fail('Key likho');
  // key ta ei user er order e thakte hobe
  const orders = (await dbGet(env, 'orders/' + user.uid)).value || {};
  const o = Object.values(orders).find((x) => x && String(x.key || '') === key);
  if (!o) return fail('Ei key ta apnar account e nei');
  const rec = (await dbGet(env, 'appData/nfpb_supids_v1/' + o.productId + '/' + o.plan)).value || {};
  const apiId = rec.kmId;
  if (!apiId) return fail('Ei plan e reset support nei');
  try {
    const url = KM_BASE + '?action=reset_key&api_id=' + encodeURIComponent(apiId) + '&key=' + encodeURIComponent(key);
    const r = await fetch(url, { headers: { 'X-API-Token': env.KEYMANAGER_API_KEY || '' } });
    const raw = await r.text();
    let j = null; try { j = JSON.parse(raw); } catch (e) {}
    if (j && (j.ok || j.success)) return json({ ok: true, message: 'Key reset hoyeche' });
    console.log('keymanager reset fail: ' + raw.slice(0, 300));
    return fail((j && (j.error || j.message)) || 'Reset hoy nai, support e jogajog koro', 400);
  } catch (e) {
    return fail('Reset service e problem', 502);
  }
}

/* ---------- Auto expire: 10 min e payment na hole deposit REJECTED (Cron: every 5 min) ---------- */
const PAY_EXPIRE_MS = 10 * 60 * 1000;
async function expirePending(env) {
  const t = await fbToken(env);
  const q = '?orderBy=' + encodeURIComponent('"state"') + '&equalTo=' + encodeURIComponent('"created"') +
    '&limitToFirst=100&access_token=' + t;
  const r = await fetch(DB_URL + '/autoPay.json' + q);
  const all = await r.json().catch(() => null);
  if (!all || typeof all !== 'object' || all.error) return 0;
  let n = 0;
  for (const ref of Object.keys(all)) {
    const ap = all[ref];
    if (!ap || ap.expired || !ap.createdAt || Date.now() - Number(ap.createdAt) < PAY_EXPIRE_MS) continue;
    try {
      // taka ashe geche kina age check (webhook miss hole)
      if (ap.invoice) {
        const c = await completePayment(env, ap.invoice);
        if (c && c.done) continue;
      }
      if (ap.kind === 'deposit' && ap.uid && ap.depId) {
        const p = 'deposits/' + ap.uid + '/' + ap.depId;
        const res = await fbTxn(env, p + '/status', (st) => st === 'PENDING' ? 'DECLINED' : undefined);
        if (res.ok) await dbPut(env, p + '/reason', 'Payment 10 minute er moddhe complete hoy nai');
      }
      await dbPut(env, 'autoPay/' + ref + '/expired', true);
      n++;
    } catch (e) {}
  }
  return n;
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const u = new URL(req.url);
    try {
      if (req.method === 'POST' && u.pathname === '/stock/buy') return await routeStockBuy(req, env);
      if (req.method === 'POST' && u.pathname === '/deposit/create') return await routeDepositCreate(req, env);
      if (req.method === 'POST' && u.pathname === '/order/create') return await routeOrderCreate(req, env);
      if (req.method === 'POST' && u.pathname === '/key/reset') return await routeKeyReset(req, env);
      if (req.method === 'POST' && u.pathname === '/webhook') return await routeWebhook(req, env);
      const m = u.pathname.match(/^\/return\/([A-Za-z0-9]+)$/);
      if (m) return await routeReturn(req, env, m[1]);
      if (u.pathname === '/') return new Response('NF Panel pay worker OK', { headers: CORS });
      return fail('Not found', 404);
    } catch (e) {
      return fail('Server error: ' + String(e.message || e).slice(0, 160), 500);
    }
  }
  ,
  async scheduled(event, env, ctx) {
    ctx.waitUntil(expirePending(env));
  }
};
