const { getStore, connectLambda } = require('@netlify/blobs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

const JWT_SECRET  = process.env.JWT_SECRET  || 'change-this-secret-please-prod';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'admin@paymentswiftbank.com').trim().toLowerCase();
const ADMIN_PASS  = (process.env.ADMIN_PASS  || 'ChangeMe123!').trim();
const BRAND_NAME  = process.env.MAIL_FROM_NAME || process.env.BRAND_NAME || 'PSB';
const INVITE_CODE = (process.env.INVITE_CODE || '').trim().toUpperCase();

const BREVO_API_KEY  = process.env.BREVO_API_KEY || '';
const MAIL_FROM      = process.env.MAIL_FROM || '';
const MAIL_FROM_NAME = process.env.MAIL_FROM_NAME || BRAND_NAME;

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.includes('change-this')) {
  console.warn('[warn] JWT_SECRET is not set to a secure value');
}

/* ==========================================================================
 * TOTP (RFC 6238) — no external dependency
 * ========================================================================== */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, value = 0; const out = [];
  for (const c of clean) {
    const idx = B32.indexOf(c); if (idx === -1) continue;
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function generateTotpSecret() { return base32Encode(crypto.randomBytes(20)); }
function totpCode(secret, counter) {
  const key = base32Decode(secret);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) |
               ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}
function verifyTotp(secret, code, windowSize = 1) {
  if (!secret || !/^\d{6}$/.test(String(code || '').trim())) return false;
  const step = Math.floor(Date.now() / 1000 / 30);
  const c = String(code).trim();
  for (let i = -windowSize; i <= windowSize; i++) if (totpCode(secret, step + i) === c) return true;
  return false;
}
function otpauthUri(email, secret, issuer = 'PSB') {
  const label = encodeURIComponent(`${issuer}:${email}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}
function generateBackupCodes(n = 10) {
  const codes = [];
  for (let i = 0; i < n; i++) {
    const raw = crypto.randomBytes(4).toString('hex').toUpperCase();
    codes.push(raw.slice(0, 4) + '-' + raw.slice(4, 8));
  }
  return codes;
}

/* ==========================================================================
 * Utilities
 * ========================================================================== */
const escHtml = s => String(s ?? '').replace(/[&<>"']/g, c =>
  ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));

function safeEqual(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

async function sendEmail(to, subject, html, text) {
  if (!to) return { ok: false, reason: 'no-recipient' };
  if (!BREVO_API_KEY || !MAIL_FROM) { console.log('[email:not-configured]', to, subject); return { ok: false, reason: 'not-configured' }; }
  const plain = (text && String(text).trim()) || String(html || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() || subject || 'Notification';
  try {
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'api-key': BREVO_API_KEY },
      body: JSON.stringify({
        sender: { email: MAIL_FROM, name: MAIL_FROM_NAME },
        to: [{ email: to }],
        subject: String(subject || 'Notification').replace(/[\r\n]/g, ' '),
        htmlContent: html || `<p>${escHtml(plain)}</p>`,
        textContent: plain
      }),
      signal: AbortSignal.timeout(8000)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { console.error('[brevo]', res.status, JSON.stringify(data)); return { ok: false, error: data }; }
    return { ok: true, id: data.messageId };
  } catch (e) {
    console.error('[brevo]', e && e.message ? e.message : e);
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

const emailShell = (title, bodyHtml) => `
<div style="font-family:Inter,Arial,sans-serif;max-width:600px;margin:0 auto;background:#f4f8ff;padding:24px">
  <div style="background:linear-gradient(135deg,#0b3d91,#1a73e8);color:#fff;padding:20px 24px;border-radius:16px 16px 0 0">
    <div style="font-weight:800;font-size:16px;letter-spacing:.3px">${escHtml(BRAND_NAME)}</div>
    <div style="font-size:13px;opacity:.9;margin-top:4px">${escHtml(title)}</div>
  </div>
  <div style="background:#fff;padding:24px;border-radius:0 0 16px 16px;color:#0a1b33;font-size:14px;line-height:1.6">
    ${bodyHtml}
    <hr style="border:none;border-top:1px solid #eef4fd;margin:20px 0">
    <div style="font-size:12px;color:#5a6b86">This is an automated message from ${escHtml(BRAND_NAME)}. Please do not reply.</div>
  </div>
</div>`;

const hdr = {
  'Content-Type': 'application/json',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS'
};
const ok  = (body, code = 200) => ({ statusCode: code, headers: hdr, body: JSON.stringify(body) });
const err = (msg,  code = 400) => ({ statusCode: code, headers: hdr, body: JSON.stringify({ error: msg }) });

function sign(u) {
  const role = (u.role === 'admin' || u.id === 'admin') ? 'admin' : 'user';
  return jwt.sign({ id: u.id, role, tv: u.tokenVersion || 0 }, JWT_SECRET, { expiresIn: '7d' });
}
function authUser(event) {
  const h = event.headers.authorization || event.headers.Authorization || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!t) return null;
  try { return jwt.verify(t, JWT_SECRET); } catch { return null; }
}
function tvOk(me, u) { if (!me || !u) return false; return Number(u.tokenVersion || 0) === Number(me.tv || 0); }
function rid(prefix = 't_') { return prefix + Date.now().toString(36) + Math.random().toString(36).slice(2, 9); }
function refNum() { return 'REF-' + Date.now().toString(36).toUpperCase() + '-' + Math.random().toString(36).slice(2, 7).toUpperCase(); }
function money(n){ return '$' + Number(n||0).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2}); }
function fmtDate(t){ return new Date(t).toLocaleString('en-US',{month:'short',day:'numeric',year:'numeric',hour:'numeric',minute:'2-digit'}); }

function genPaymentId(existing) {
  const CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for (let attempt = 0; attempt < 50; attempt++) {
    let s = '';
    for (let i = 0; i < 9; i++) s += CHARS[crypto.randomInt(0, CHARS.length)];
    const id = 'PSB-' + s;
    if (!existing.has(id.toUpperCase())) return id;
  }
  return 'PSB-' + Date.now().toString(36).toUpperCase().slice(-9);
}

function publicUser(u) {
  return {
    id: u.id,
    role: (u.role === 'admin' || u.id === 'admin') ? 'admin' : 'user',
    fullName: u.fullName, email: u.email, phone: u.phone, dob: u.dob,
    nationality: u.nationality, gender: u.gender, wallet: u.wallet,
    accountNumber: u.accountNumber, balance: Number(u.balance || 0),
    status: u.status || 'active',
    paymentId: u.paymentId,
    hasPin: !!u.pinHash,
    has2FA: !!u.totpEnabled,
    hasAuthenticator: !!u.totpEnabled,
    withdrawalRestricted: u.withdrawalRestricted !== false,
    withdrawalLimit: u.withdrawalLimit || 10000,
    avatarUrl: u.avatarUrl || null,
    verified: !!u.verified,
    emailVerified: !!u.emailVerified,
    emailNotifications: u.emailNotifications !== false,
    savedMethods: (u.savedMethods || []).map(m => ({
      id: m.id, methodKey: m.methodKey, methodName: m.methodName,
      fields: m.fields || {}, createdAt: m.createdAt
    })),
    createdAt: u.createdAt,
    notificationPrefs: u.notificationPrefs || {}
  };
}
function publicUserForUser(u) {
  const p = publicUser(u);
  if (p.role === 'user') { delete p.withdrawalRestricted; delete p.withdrawalLimit; }
  return p;
}
function adminObject() {
  return {
    id: 'admin', role: 'admin', fullName: 'Payment Swift Bank Admin',
    email: ADMIN_EMAIL, phone: '—', dob: '—', nationality: '—', gender: '—',
    wallet: 'PayPal', accountNumber: '1000000000', balance: 0,
    status: 'active', createdAt: 0, withdrawalRestricted: false,
    hasAuthenticator: false
  };
}

const DEFAULT_METHODS = [
  { key:'cashapp',  name:'Cash App',      placeholder:'Cash App $cashtag or email', logo:'https://upload.wikimedia.org/wikipedia/commons/thumb/5/56/Cash_App_logo.svg/120px-Cash_App_logo.svg.png', extraFields:[] },
  { key:'paypal',   name:'PayPal',        placeholder:'PayPal email',               logo:'https://www.paypalobjects.com/webstatic/icon/pp258.png', extraFields:[] },
  { key:'zelle',    name:'Zelle',         placeholder:'Zelle email or phone',       logo:'https://upload.wikimedia.org/wikipedia/commons/thumb/b/b4/Zelle_logo.svg/120px-Zelle_logo.svg.png', extraFields:[] },
  { key:'bank',     name:'Bank Transfer', placeholder:'Account number',             logo:'https://cdn-icons-png.flaticon.com/512/2830/2830284.png', extraFields:[
    { key:'bankName', label:'Bank Name', required:true },
    { key:'accountName', label:'Account Name', required:true },
    { key:'routingNumber', label:'Routing Number', required:false }
  ]},
  { key:'skrill',   name:'Skrill',        placeholder:'Skrill email',               logo:'https://upload.wikimedia.org/wikipedia/commons/thumb/9/9c/Skrill_logo.svg/120px-Skrill_logo.svg.png', extraFields:[] },
  { key:'neteller', name:'Neteller',      placeholder:'Neteller account email',     logo:'https://upload.wikimedia.org/wikipedia/commons/thumb/0/0e/Neteller_logo.svg/120px-Neteller_logo.svg.png', extraFields:[] },
  { key:'chime',    name:'Chime',         placeholder:'Chime email or $ChimeSign',  logo:'https://upload.wikimedia.org/wikipedia/commons/thumb/6/6a/Chime_logo.svg/120px-Chime_logo.svg.png', extraFields:[] }
];

function defaultSettings() {
  return {
    platformName: BRAND_NAME,
    transferFee: 0, withdrawFee: 0,
    minTransfer: 0.01, maxTransfer: 1000000,
    minWithdraw: 0.01, maxWithdraw: 100000,
    withdrawalRestrictionDefault: true,
    requireEmailVerification: true,
    requireAuthenticator: false,
    supportOnline: true,
    methods: DEFAULT_METHODS.map(m => ({ ...m, enabled: true })),
    supportChannels: [
      { id: 'tg', name: 'Telegram', type: 'link', value: 'https://t.me/paymentswiftbank', enabled: false },
      { id: 'wa', name: 'WhatsApp', type: 'link', value: 'https://wa.me/10000000000', enabled: false },
      { id: 'zg', name: 'Zangi', type: 'text', value: 'paymentswiftbank', enabled: false },
      { id: 'em', name: 'Email', type: 'email', value: 'support@paymentswiftbank.com', enabled: false }
    ]
  };
}

const PATH_ALIASES = {
  '/admin/user/fund':               '/admin/fund',
  '/admin/user/toggle-status':      '/admin/toggle',
  '/admin/user/restrict-withdrawal':'/admin/withdrawal-restrict',
  '/admin/user/email-toggle':       '/admin/user-email-toggle',
  '/admin/user/message':            '/admin/message-user',
  '/admin/user/delete':             '/admin/delete-user'
};

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 204, headers: hdr, body: '' };
  try { connectLambda(event); } catch (_) {}

  let path = (event.path || '').replace(/^\/\.netlify\/functions\/api/, '').replace(/^\/api/, '') || '/';
  if (PATH_ALIASES[path]) path = PATH_ALIASES[path];

  const method = event.httpMethod;
  let body = {};
  if (event.body) { try { body = JSON.parse(event.body); } catch (_) {} }

  try {
    const usersStore    = getStore('users');
    const txStore       = getStore('transactions');
    const notifStore    = getStore('notifications');
    const auditStore    = getStore('audit');
    const settingsStore = getStore('settings');
    const sessionsStore = getStore('sessions');
    const pendingStore  = getStore('pending_registrations');
    const chatStore     = getStore('chat');
    const countersStore = getStore('counters');

    const { blobs } = await usersStore.list();
    const userList = await Promise.all(blobs.map(b => usersStore.get(b.key, { type: 'json' })));
    const users = userList.filter(Boolean);

    const byId = new Map(), byPaymentId = new Map(), byEmail = new Map(), byAccount = new Map();
    for (const u of users) {
      byId.set(u.id, u);
      if (u.role !== 'admin' && u.id !== 'admin') {
        if (u.paymentId) byPaymentId.set(u.paymentId.toUpperCase(), u);
        if (u.email) byEmail.set(u.email.toLowerCase(), u);
        if (u.accountNumber) byAccount.set(String(u.accountNumber), u);
      }
    }
    const admin = adminObject();
    byId.set('admin', admin);

    const saveUser = (u) => usersStore.setJSON(u.id, u);
    const getTx    = async (uid) => (await txStore.get('tx_' + uid, { type: 'json' })) || [];
    const saveTx   = (uid, list) => txStore.setJSON('tx_' + uid, list);
    const getNotifs = async (uid) => (await notifStore.get('n_' + uid, { type: 'json' })) || [];
    const saveNotifs = (uid, list) => notifStore.setJSON('n_' + uid, list.slice(0, 100));
    const getAudit  = async () => (await auditStore.get('audit_log', { type: 'json' })) || [];
    const addAudit  = async (entry) => {
      const log = await getAudit(); log.unshift({ ...entry, ts: Date.now() });
      await auditStore.setJSON('audit_log', log.slice(0, 2000));
    };

    const getSettings = async () => {
      const s = await settingsStore.get('platform', { type: 'json' });
      if (!s) return defaultSettings();
      if (!Array.isArray(s.methods)) {
        const oldMap = s.withdrawMethods || {};
        s.methods = DEFAULT_METHODS.map(m => ({ ...m, enabled: oldMap[m.key] !== false }));
      }
      s.methods = s.methods.map(m => ({ extraFields: [], ...m }));
      if (!Array.isArray(s.supportChannels)) s.supportChannels = defaultSettings().supportChannels;
      if (typeof s.requireAuthenticator !== 'boolean') s.requireAuthenticator = false;
      return s;
    };
    const saveSettings = (s) => settingsStore.setJSON('platform', s);
    const settings = await getSettings();

    const publicSettings = {
      platformName: settings.platformName,
      transferFee: Number(settings.transferFee || 0),
      minTransfer: Number(settings.minTransfer || 0.01),
      maxTransfer: Number(settings.maxTransfer || 1000000),
      minWithdraw: Number(settings.minWithdraw || 0.01),
      maxWithdraw: Number(settings.maxWithdraw || 100000),
      requireEmailVerification: settings.requireEmailVerification !== false,
      requireAuthenticator: settings.requireAuthenticator === true,
      supportOnline: settings.supportOnline !== false,
      methods: (settings.methods || []).filter(m => m.enabled !== false),
      supportChannels: (settings.supportChannels || []).filter(c => c.enabled)
    };

    async function notify(uid, title, message, kind = 'info') {
      const list = await getNotifs(uid);
      list.unshift({ id: rid('n_'), title, message, kind, read: false, ts: Date.now() });
      await saveNotifs(uid, list);
    }
    async function addTx(uid, tx) {
      const list = await getTx(uid); list.unshift(tx);
      await saveTx(uid, list.slice(0, 500));
      try {
        const key = 'totals';
        const totals = (await countersStore.get(key, { type: 'json' })) || { transferred: 0, credits: 0, withdrawals: 0, count: 0 };
        if (tx.type === 'sent')     totals.transferred += Number(tx.amount || 0);
        if (tx.type === 'credit')   totals.credits     += Number(tx.amount || 0);
        if (tx.type === 'withdraw') totals.withdrawals += Number(tx.amount || 0);
        totals.count++;
        await countersStore.setJSON(key, totals);
      } catch (_) {}
    }
    async function maybeEmail(u, subject, html, opts = {}) {
      if (!u || !u.email) return;
      const important = opts.important === true;
      if (!important && u.emailNotifications === false) return;
      if (u.status === 'frozen' && !important) return;
      await sendEmail(u.email, subject, html);
    }
    function resolveRecipient(query) {
      if (!query) return null;
      const q = String(query).trim(); if (!q) return null;
      return byPaymentId.get(q.toUpperCase()) || byAccount.get(q) || byEmail.get(q.toLowerCase()) || null;
    }

    const OTP_TTL_MS = 10 * 60 * 1000;
    const RESEND_COOLDOWN_MS = 45 * 1000;
    const existingPaymentIds = new Set();
    for (const u of users) if (u.paymentId) existingPaymentIds.add(u.paymentId.toUpperCase());

    async function createPendingRegistration(payload) {
      const id = rid('pr_');
      const code = String(Math.floor(100000 + Math.random() * 900000));
      const rec = { id, ...payload, code, codeExpires: Date.now() + OTP_TTL_MS, lastSent: Date.now(), attempts: 0, createdAt: Date.now() };
      await pendingStore.setJSON(id, rec);
      await sendEmail(payload.email, BRAND_NAME + ' — Verify your email',
        emailShell('Verify your email address', `
          <p>Welcome to <b>${escHtml(BRAND_NAME)}</b>! Use the code below to verify your email address:</p>
          <div style="font-size:32px;font-weight:800;letter-spacing:8px;text-align:center;color:#0b3d91;padding:16px;background:#f4f8ff;border-radius:12px;margin:16px 0">${code}</div>
          <p>This code expires in 10 minutes. If you didn't request this, you can ignore this email.</p>
        `), `Your verification code is: ${code}`);
      return rec;
    }

    async function issueTotpSetup(user) {
      const secret = generateTotpSecret();
      const backupCodes = generateBackupCodes(10);
      user.totpSecret = secret;
      user.totpBackupCodes = backupCodes.map(c => bcrypt.hashSync(c, 8));
      user.totpPendingBackupCodesPlain = backupCodes;
      user.totpEnabled = false;
      user.totpPending = true;
      await saveUser(user);
      return { secret, otpauthUri: otpauthUri(user.email, secret, BRAND_NAME), backupCodes };
    }

    /* ======================================================================
     * REGISTER
     * ====================================================================== */
    if (path === '/register' && method === 'POST') {
      const { fullName, email, phone, dob, nationality, gender, wallet, password, savedMethod, inviteCode, useAuthenticator } = body;

      if (INVITE_CODE) {
        const given = String(inviteCode || '').trim().toUpperCase();
        if (!given) return err('A valid invitation code is required');
        if (given !== INVITE_CODE) return err('Invalid invitation code');
      }
      if (!fullName || !email || !password) return err('Missing fields');
      const em = email.trim().toLowerCase();
      if (em === ADMIN_EMAIL) return err('Email already exists', 409);
      if (byEmail.has(em)) return err('Email already exists', 409);

      const paymentId = genPaymentId(existingPaymentIds);
      const emailVerif = settings.requireEmailVerification !== false;
      const authForced = settings.requireAuthenticator === true;
      const wantsAuth  = useAuthenticator === true || authForced;

      if (!emailVerif && !wantsAuth) {
        const id = 'id_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
        let acct;
        do { acct = String(Math.floor(1000000000 + Math.random() * 9000000000)); } while (users.some(u => u.accountNumber === acct));
        const user = {
          id, role: 'user', fullName, email: em, phone, dob, nationality, gender, wallet,
          passwordHash: await bcrypt.hash(password, 10),
          accountNumber: acct, balance: 0, status: 'active', paymentId,
          withdrawalRestricted: settings.withdrawalRestrictionDefault !== false,
          withdrawalLimit: 10000, createdAt: Date.now(),
          emailVerified: true, emailNotifications: true, tokenVersion: 0,
          savedMethods: savedMethod ? [{ id: rid('sm_'), methodKey: savedMethod.methodKey || savedMethod.key, methodName: savedMethod.methodName || savedMethod.name, fields: savedMethod.fields || {}, createdAt: Date.now() }] : []
        };
        await saveUser(user); await saveTx(user.id, []);
        await notify(user.id, 'Welcome to ' + BRAND_NAME + '!', 'Your account is ready. Please set a transaction PIN for security.', 'welcome');
        await sendEmail(user.email, 'Welcome to ' + BRAND_NAME,
          emailShell('Welcome!', `<p>Hi ${escHtml(fullName)}, your account has been created successfully.</p><p>Payment ID: <b>${escHtml(paymentId)}</b><br>Account Number: <b>${escHtml(acct)}</b></p>`));
        return ok({ token: sign(user), user: publicUserForUser(user), paymentId });
      }

      if (!emailVerif && wantsAuth) {
        const id = 'id_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
        let acct;
        do { acct = String(Math.floor(1000000000 + Math.random() * 9000000000)); } while (users.some(u => u.accountNumber === acct));
        const user = {
          id, role: 'user', fullName, email: em, phone, dob, nationality, gender, wallet,
          passwordHash: await bcrypt.hash(password, 10),
          accountNumber: acct, balance: 0, status: 'active', paymentId,
          withdrawalRestricted: settings.withdrawalRestrictionDefault !== false,
          withdrawalLimit: 10000, createdAt: Date.now(),
          emailVerified: true, emailNotifications: true, tokenVersion: 0,
          totpEnabled: false, totpPending: false,
          savedMethods: savedMethod ? [{ id: rid('sm_'), methodKey: savedMethod.methodKey || savedMethod.key, methodName: savedMethod.methodName || savedMethod.name, fields: savedMethod.fields || {}, createdAt: Date.now() }] : []
        };
        const totpSetup = await issueTotpSetup(user);
        await saveTx(user.id, []);
        return ok({ ok: true, requiresTotp: true, userId: user.id, paymentId, totp: totpSetup, message: 'Scan the QR key with your authenticator app and verify a code to finish setup.' });
      }

      const rec = await createPendingRegistration({
        fullName, email: em, phone, dob, nationality, gender, wallet,
        passwordHash: await bcrypt.hash(password, 10),
        paymentId, wantsAuth, savedMethod: savedMethod || null
      });
      return ok({ ok: true, pendingId: rec.id, requiresVerification: true, requiresTotp: wantsAuth, paymentId, message: 'Verification code sent to your email' });
    }

    /* ---- Verify email ---- */
    if (path === '/verify-email' && method === 'POST') {
      const { pendingId, code } = body;
      if (!pendingId || !code) return err('Enter the verification code');
      const rec = await pendingStore.get(pendingId, { type: 'json' });
      if (!rec) return err('Registration expired. Please start over.', 404);
      if (rec.codeExpires < Date.now()) return err('Code expired. Please request a new one.', 400);
      if (String(rec.code) !== String(code).trim()) {
        rec.attempts = (rec.attempts || 0) + 1;
        if (rec.attempts >= 5) { await pendingStore.delete(pendingId); return err('Too many attempts. Please start registration again.', 400); }
        await pendingStore.setJSON(pendingId, rec); return err('Invalid code');
      }
      if (byEmail.has(rec.email)) return err('Email already registered', 409);

      const id = 'id_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
      let acct;
      do { acct = String(Math.floor(1000000000 + Math.random() * 9000000000)); } while (users.some(u => u.accountNumber === acct));
      const user = {
        id, role: 'user', fullName: rec.fullName, email: rec.email,
        phone: rec.phone, dob: rec.dob, nationality: rec.nationality,
        gender: rec.gender, wallet: rec.wallet, passwordHash: rec.passwordHash,
        accountNumber: acct, balance: 0, status: 'active', paymentId: rec.paymentId,
        withdrawalRestricted: settings.withdrawalRestrictionDefault !== false,
        withdrawalLimit: 10000, createdAt: Date.now(),
        emailVerified: true, emailNotifications: true, tokenVersion: 0,
        totpEnabled: false, totpPending: false,
        savedMethods: rec.savedMethod ? [{ id: rid('sm_'), methodKey: rec.savedMethod.methodKey || rec.savedMethod.key, methodName: rec.savedMethod.methodName || rec.savedMethod.name, fields: rec.savedMethod.fields || {}, createdAt: Date.now() }] : []
      };
      await saveUser(user); await saveTx(user.id, []);
      await pendingStore.delete(pendingId);

      if (rec.wantsAuth) {
        const totpSetup = await issueTotpSetup(user);
        return ok({ ok: true, requiresTotp: true, userId: user.id, totp: totpSetup, message: 'Email verified. Set up your authenticator app.' });
      }
      await notify(user.id, 'Welcome to ' + BRAND_NAME + '!', 'Your account is ready. Please set a transaction PIN for security.', 'welcome');
      await sendEmail(user.email, 'Welcome to ' + BRAND_NAME,
        emailShell('Welcome!', `<p>Hi ${escHtml(rec.fullName)}, your account has been verified and created successfully.</p>
          <p>Payment ID: <b>${escHtml(user.paymentId)}</b><br>Account Number: <b>${escHtml(acct)}</b></p>`));
      return ok({ token: sign(user), user: publicUserForUser(user) });
    }

    /* ---- Finalize TOTP setup (post-signup) ---- */
    if (path === '/totp/finalize' && method === 'POST') {
      const { userId, code } = body;
      if (!userId || !code) return err('Missing fields');
      const u = byId.get(userId);
      if (!u) return err('User not found', 404);
      if (!u.totpSecret || !u.totpPending) return err('No pending authenticator setup', 400);
      if (!verifyTotp(u.totpSecret, code)) return err('Invalid code — try again', 401);
      u.totpEnabled = true; u.totpPending = false; u.totpVerifiedAt = Date.now();
      const plainBackup = u.totpPendingBackupCodesPlain || [];
      delete u.totpPendingBackupCodesPlain;
      await saveUser(u);
      await notify(u.id, 'Authenticator enabled', 'Two-factor authentication is now active on your account.', 'security');
      return ok({ ok: true, token: sign(u), user: publicUserForUser(u), backupCodes: plainBackup });
    }

    /* ======================================================================
     * LOGIN — with TOTP
     * ====================================================================== */
    if (path === '/login' && method === 'POST') {
      const email = (body.email || '').trim().toLowerCase();
      const password = body.password || '';
      const code = (body.code || body.totp || '').trim();

      if (email === ADMIN_EMAIL) {
        if (!safeEqual(password, ADMIN_PASS)) return err('Invalid email or password', 401);
        const adminRec = users.find(u => u.id === 'admin' || u.role === 'admin');
        if (adminRec && adminRec.totpEnabled && adminRec.totpSecret) {
          if (!code) return ok({ ok: false, requiresTotp: true, message: 'Enter your authenticator code' }, 401);
          const isTotp = verifyTotp(adminRec.totpSecret, code);
          const isBackup = !isTotp && (adminRec.totpBackupCodes || []).some(h => bcrypt.compareSync(code, h));
          if (!isTotp && !isBackup) return err('Invalid authenticator code', 401);
          if (isBackup) { adminRec.totpBackupCodes = (adminRec.totpBackupCodes || []).filter(h => !bcrypt.compareSync(code, h)); await saveUser(adminRec); }
        }
        const sess = { id: rid('s_'), userId: 'admin', ip: event.headers['x-forwarded-for'] || 'unknown', ua: event.headers['user-agent'] || 'unknown', ts: Date.now() };
        const existingSessions = (await sessionsStore.get('u_admin', { type: 'json' })) || [];
        existingSessions.unshift(sess);
        await sessionsStore.setJSON('u_admin', existingSessions.slice(0, 20));
        return ok({ token: sign(admin), user: publicUser(admin) });
      }

      const u = byEmail.get(email);
      if (!u) return err('Invalid email or password', 401);
      const good = await bcrypt.compare(password, u.passwordHash || '');
      if (!good) return err('Invalid email or password', 401);
      if (u.status === 'frozen') return err('Account suspended. Contact support.', 403);

      if (u.totpEnabled && u.totpSecret) {
        if (!code) return ok({ ok: false, requiresTotp: true, message: 'Enter your authenticator code' }, 401);
        const isTotp = verifyTotp(u.totpSecret, code);
        const isBackup = !isTotp && (u.totpBackupCodes || []).some(h => bcrypt.compareSync(code, h));
        if (!isTotp && !isBackup) return err('Invalid authenticator code', 401);
        if (isBackup) {
          u.totpBackupCodes = (u.totpBackupCodes || []).filter(h => !bcrypt.compareSync(code, h));
          await saveUser(u);
          await notify(u.id, 'Backup code used', 'A backup code was used to log in. If this was not you, disable 2FA and reset your password.', 'security');
        }
      }
      const sess = { id: rid('s_'), userId: u.id, ip: event.headers['x-forwarded-for'] || 'unknown', ua: event.headers['user-agent'] || 'unknown', ts: Date.now() };
      const existingSessions = (await sessionsStore.get('u_' + u.id, { type: 'json' })) || [];
      existingSessions.unshift(sess);
      await sessionsStore.setJSON('u_' + u.id, existingSessions.slice(0, 20));
      return ok({ token: sign(u), user: publicUserForUser(u) });
    }

    if (path === '/check-totp' && method === 'POST') {
      const email = (body.email || '').trim().toLowerCase();
      if (!email) return err('Email is required');
      if (email === ADMIN_EMAIL) {
        const adminRec = users.find(u => u.id === 'admin' || u.role === 'admin');
        return ok({ requiresTotp: !!(adminRec && adminRec.totpEnabled), isAdmin: true });
      }
      const u = byEmail.get(email);
      if (!u) return ok({ requiresTotp: false });
      return ok({ requiresTotp: !!u.totpEnabled });
    }

    /* ---- User TOTP management ---- */
    if (path === '/totp/setup' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired', 401);
      if (u.totpEnabled) return err('Authenticator is already enabled', 400);
      const totpSetup = await issueTotpSetup(u);
      return ok(totpSetup);
    }
    if (path === '/totp/verify' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const { code } = body;
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired', 401);
      if (!u.totpSecret || !u.totpPending) return err('No pending setup', 400);
      if (!verifyTotp(u.totpSecret, code)) return err('Invalid code', 401);
      u.totpEnabled = true; u.totpPending = false; u.totpVerifiedAt = Date.now();
      const plainBackup = u.totpPendingBackupCodesPlain || [];
      delete u.totpPendingBackupCodesPlain;
      await saveUser(u);
      await notify(u.id, 'Authenticator enabled', 'Two-factor authentication is now active.', 'security');
      await addAudit({ action: 'totp_enabled', userId: u.id, ts: Date.now() });
      return ok({ ok: true, backupCodes: plainBackup, user: publicUserForUser(u) });
    }
    if (path === '/totp/disable' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const { password, code } = body;
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired', 401);
      if (settings.requireAuthenticator === true) return err('Authenticator is required platform-wide and cannot be disabled. Contact support.', 403);
      if (!await bcrypt.compare(password || '', u.passwordHash || '')) return err('Wrong password', 401);
      const okCode = verifyTotp(u.totpSecret, code) || (u.totpBackupCodes || []).some(h => bcrypt.compareSync(code || '', h));
      if (!okCode) return err('Invalid authenticator code', 401);
      delete u.totpSecret; delete u.totpBackupCodes; delete u.totpEnabled; delete u.totpPending; delete u.totpVerifiedAt;
      await saveUser(u);
      await notify(u.id, 'Authenticator disabled', 'Two-factor authentication has been turned off.', 'security');
      await addAudit({ action: 'totp_disabled', userId: u.id, ts: Date.now() });
      return ok({ ok: true, user: publicUserForUser(u) });
    }

    /* ---- Forgot / Reset password ---- */
    if (path === '/forgot-password' && method === 'POST') {
      const { email, paymentId } = body;
      if (!email || !paymentId) return err('Enter email and Payment ID');
      const u = byEmail.get((email || '').trim().toLowerCase());
      const pid = String(paymentId || '').replace(/\s+/g, '').toUpperCase();
      const storedPid = String((u && u.paymentId) || '').replace(/\s+/g, '').toUpperCase();
      if (!u || storedPid !== pid) return err('No matching account found', 404);
      if (u.totpEnabled && u.totpSecret) return ok({ ok: true, requiresTotp: true, message: 'Enter your authenticator code to continue password reset.' });

      const otp = String(Math.floor(100000 + Math.random() * 900000));
      u.resetOtp = otp; u.resetOtpExpiry = Date.now() + 10 * 60 * 1000; u.resetOtpAttempts = 0;
      await saveUser(u);
      const sendRes = await sendEmail(u.email, BRAND_NAME + ' — Password reset code',
        emailShell('Password Reset', `<p>Your password reset code is:</p>
          <div style="font-size:32px;font-weight:800;letter-spacing:8px;text-align:center;color:#0b3d91;padding:16px;background:#f4f8ff;border-radius:12px;margin:16px 0">${otp}</div>
          <p>This code expires in 10 minutes.</p>`),
        `Your password reset code is: ${otp}`);
      if (!sendRes.ok) return err('Could not send email: ' + JSON.stringify(sendRes.error || sendRes.reason || 'unknown'), 500);
      const devMode = process.env.DEV_MODE === 'true';
      return ok({ ok: true, message: 'OTP sent to your email', ...(devMode ? { devOtp: otp } : {}) });
    }

    if (path === '/forgot-password/totp' && method === 'POST') {
      const { email, paymentId, code } = body;
      if (!email || !paymentId || !code) return err('Enter email, Payment ID, and authenticator code');
      const u = byEmail.get((email || '').trim().toLowerCase());
      const pid = String(paymentId || '').replace(/\s+/g, '').toUpperCase();
      const storedPid = String((u && u.paymentId) || '').replace(/\s+/g, '').toUpperCase();
      if (!u || storedPid !== pid) return err('No matching account', 404);
      if (!u.totpEnabled || !u.totpSecret) return err('Authenticator is not enabled on this account', 400);
      const isTotp = verifyTotp(u.totpSecret, code);
      const isBackup = !isTotp && (u.totpBackupCodes || []).some(h => bcrypt.compareSync(code, h));
      if (!isTotp && !isBackup) return err('Invalid authenticator code', 401);
      if (isBackup) u.totpBackupCodes = (u.totpBackupCodes || []).filter(h => !bcrypt.compareSync(code, h));
      const resetToken = crypto.randomBytes(24).toString('hex');
      u.resetToken = resetToken; u.resetTokenExpiry = Date.now() + 15 * 60 * 1000;
      await saveUser(u);
      return ok({ ok: true, resetToken, message: 'Authenticator verified. Set your new password.' });
    }

    if (path === '/reset-password' && method === 'POST') {
      const { email, paymentId, otp, newPassword, resetToken } = body;
      if (!newPassword || newPassword.length < 6) return err('Password must be 6+ chars');
      const u = byEmail.get((email || '').trim().toLowerCase());
      const pid = String(paymentId || '').replace(/\s+/g, '').toUpperCase();
      const storedPid = String((u && u.paymentId) || '').replace(/\s+/g, '').toUpperCase();
      if (!u || storedPid !== pid) return err('No matching account', 404);

      if (resetToken) {
        if (!u.resetToken || u.resetToken !== resetToken) return err('Invalid reset token', 401);
        if ((u.resetTokenExpiry || 0) < Date.now()) return err('Reset token expired', 401);
        u.passwordHash = await bcrypt.hash(newPassword, 10);
        delete u.resetToken; delete u.resetTokenExpiry;
        u.tokenVersion = (u.tokenVersion || 0) + 1;
        await saveUser(u);
        await notify(u.id, 'Password reset', 'Your password was reset successfully.', 'security');
        return ok({ ok: true });
      }

      if (!u.resetOtp) return err('No active reset. Request a new code.', 400);
      if ((u.resetOtpAttempts || 0) >= 5) {
        delete u.resetOtp; delete u.resetOtpExpiry; delete u.resetOtpAttempts;
        await saveUser(u); return err('Too many attempts. Request a new code.', 400);
      }
      if (u.resetOtp !== otp) { u.resetOtpAttempts = (u.resetOtpAttempts || 0) + 1; await saveUser(u); return err('Invalid OTP', 401); }
      if ((u.resetOtpExpiry || 0) < Date.now()) return err('OTP expired', 401);
      u.passwordHash = await bcrypt.hash(newPassword, 10);
      delete u.resetOtp; delete u.resetOtpExpiry; delete u.resetOtpAttempts;
      u.tokenVersion = (u.tokenVersion || 0) + 1;
      await saveUser(u);
      await notify(u.id, 'Password reset', 'Your password was reset successfully.', 'security');
      return ok({ ok: true });
    }

    if (path === '/resend-verification' && method === 'POST') {
      const { pendingId } = body;
      if (!pendingId) return err('Missing pendingId');
      const rec = await pendingStore.get(pendingId, { type: 'json' });
      if (!rec) return err('Registration expired. Please start over.', 404);
      if (Date.now() - rec.lastSent < RESEND_COOLDOWN_MS) return err('Please wait a moment before requesting another code.');
      const code = String(Math.floor(100000 + Math.random() * 900000));
      rec.code = code; rec.codeExpires = Date.now() + OTP_TTL_MS; rec.lastSent = Date.now(); rec.attempts = 0;
      await pendingStore.setJSON(pendingId, rec);
      await sendEmail(rec.email, BRAND_NAME + ' — New verification code',
        emailShell('Your new verification code', `
          <p>Your new verification code is:</p>
          <div style="font-size:32px;font-weight:800;letter-spacing:8px;text-align:center;color:#0b3d91;padding:16px;background:#f4f8ff;border-radius:12px;margin:16px 0">${code}</div>
          <p>This code expires in 10 minutes.</p>
        `), `Your verification code is: ${code}`);
      return ok({ ok: true, message: 'New code sent' });
    }

    if (path === '/settings' && method === 'GET') return ok({ settings: publicSettings });

    if (path === '/me' && method === 'GET') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      if (me.role === 'admin') {
        const [transactions, notifications, sessions] = await Promise.all([
          getTx('admin'), getNotifs('admin'), sessionsStore.get('u_admin', { type: 'json' }).then(x => x || [])
        ]);
        return ok({ user: publicUser(admin), transactions, notifications, sessions, settings: publicSettings });
      }
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired, please log in again', 401);
      const [transactions, notifications, sessions] = await Promise.all([
        getTx(u.id), getNotifs(u.id), sessionsStore.get('u_' + u.id, { type: 'json' }).then(x => x || [])
      ]);
      return ok({ user: publicUserForUser(u), transactions, notifications, sessions, settings: publicSettings });
    }

    if (path === '/search-recipient' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const q = body.query || body.paymentId;
      if (!q) return err('Enter a recipient');
      const rec = resolveRecipient(q);
      if (!rec) return err('No user found', 404);
      if (rec.id === me.id) return err('Cannot send to yourself');
      return ok({ recipient: { fullName: rec.fullName, paymentId: rec.paymentId, accountNumber: rec.accountNumber, email: rec.email, status: rec.status } });
    }

    if (path === '/set-pin' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const { pin, password } = body;
      if (!/^\d{4,6}$/.test(pin || '')) return err('PIN must be 4-6 digits');
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired', 401);
      if (!bcrypt.compareSync(password || '', u.passwordHash || '')) return err('Wrong password', 401);
      u.pinHash = bcrypt.hashSync(pin, 10); u.pinAttempts = 0;
      await saveUser(u);
      await notify(u.id, 'Transaction PIN set', 'Your transaction PIN has been successfully set.', 'security');
      await addAudit({ action: 'pin_set', userId: u.id, ts: Date.now() });
      return ok({ ok: true });
    }

    async function verifyPin(u, pin) {
      if (!u.pinHash) return { ok: false, code: 'no_pin', msg: 'Set your transaction PIN first' };
      if ((u.pinLockedUntil || 0) > Date.now()) return { ok: false, code: 'locked', msg: 'PIN locked. Try again later.' };
      const good = await bcrypt.compare(pin || '', u.pinHash);
      if (!good) {
        u.pinAttempts = (u.pinAttempts || 0) + 1;
        if (u.pinAttempts >= 5) { u.pinLockedUntil = Date.now() + 15 * 60 * 1000; u.pinAttempts = 0; }
        return { ok: false, code: 'wrong', msg: 'Incorrect PIN' };
      }
      u.pinAttempts = 0; return { ok: true };
    }

    if (path === '/send' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const { to, amount, note, pin } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');
      if (amt < settings.minTransfer) return err('Below minimum transfer');
      if (amt > settings.maxTransfer) return err('Above maximum transfer');
      const sender = byId.get(me.id);
      if (!sender || sender.role === 'admin') return err('Sender not found', 404);
      if (!tvOk(me, sender)) return err('Session expired', 401);
      if (sender.status !== 'active') return err('Account not active', 403);
      const rec = resolveRecipient(to);
      if (!rec) return err('Recipient not found', 404);
      if (rec.id === sender.id) return err('Cannot send to yourself');
      if (rec.status !== 'active') return err('Recipient account not active', 403);
      const fee = Number(settings.transferFee || 0); const total = amt + fee;
      if (Number(sender.balance) < total) return err('Insufficient balance');
      const pv = await verifyPin(sender, pin);
      if (!pv.ok) { await saveUser(sender); return err(pv.msg, 403); }
      sender.balance = Number(sender.balance) - total; rec.balance = Number(rec.balance) + amt;
      await Promise.all([saveUser(sender), saveUser(rec)]);
      const ref = refNum(); const stamp = Date.now();
      const senderTx = { id: rid('t_'), ref, type: 'sent', amount: amt, fee, total, party: rec.fullName, partyPaymentId: rec.paymentId, partyAccount: rec.accountNumber, senderName: sender.fullName, senderPaymentId: sender.paymentId, note: note || '', date: stamp, status: 'success' };
      const receiverTx = { id: rid('t_'), ref, type: 'received', amount: amt, fee: 0, total: amt, party: sender.fullName, partyPaymentId: sender.paymentId, partyAccount: sender.accountNumber, senderName: sender.fullName, senderPaymentId: sender.paymentId, note: note || '', date: stamp, status: 'success' };
      await Promise.all([
        addTx(sender.id, senderTx), addTx(rec.id, receiverTx),
        notify(sender.id, 'Money sent', `You sent ${money(amt)} to ${rec.fullName}`, 'tx'),
        notify(rec.id, 'Money received', `You received ${money(amt)} from ${sender.fullName}`, 'tx')
      ]);
      const debitHtml = emailShell('Debit Confirmation', `<p>Hi ${escHtml(sender.fullName)},</p><p>Your transfer has been sent successfully.</p>
        <table style="width:100%;border-collapse:collapse;margin:14px 0;font-size:13px">
          <tr><td style="padding:6px 0;color:#5a6b86">Amount</td><td style="text-align:right;font-weight:700">${money(amt)}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Fee</td><td style="text-align:right">${money(fee)}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Total</td><td style="text-align:right;font-weight:700">${money(total)}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Recipient</td><td style="text-align:right">${escHtml(rec.fullName)} (${escHtml(rec.paymentId || '')})</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Transaction ID</td><td style="text-align:right;font-family:monospace">${ref}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Date</td><td style="text-align:right">${fmtDate(stamp)}</td></tr>
          ${note ? `<tr><td style="padding:6px 0;color:#5a6b86">Note</td><td style="text-align:right">${escHtml(note)}</td></tr>` : ''}
        </table>`);
      const creditHtml = emailShell('Credit Confirmation', `<p>Hi ${escHtml(rec.fullName)},</p><p>You have received a payment.</p>
        <table style="width:100%;border-collapse:collapse;margin:14px 0;font-size:13px">
          <tr><td style="padding:6px 0;color:#5a6b86">Amount</td><td style="text-align:right;font-weight:700">${money(amt)}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Sender</td><td style="text-align:right">${escHtml(sender.fullName)} (${escHtml(sender.paymentId || '')})</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Transaction ID</td><td style="text-align:right;font-family:monospace">${ref}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Date</td><td style="text-align:right">${fmtDate(stamp)}</td></tr>
          ${note ? `<tr><td style="padding:6px 0;color:#5a6b86">Note</td><td style="text-align:right">${escHtml(note)}</td></tr>` : ''}
        </table>`);
      await Promise.all([
        maybeEmail(sender, `Debit: ${money(amt)} sent — ${ref}`, debitHtml, { important: true }),
        maybeEmail(rec, `Credit: ${money(amt)} received — ${ref}`, creditHtml, { important: true })
      ]);
      return ok({ ok: true, ref, fee, total, receipt: { ref, amount: amt, fee, total, party: rec.fullName, partyPaymentId: rec.paymentId, partyAccount: rec.accountNumber, senderName: sender.fullName, senderPaymentId: sender.paymentId, note: note || '', date: stamp, status: 'success' } });
    }

    if (path === '/withdraw' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const { amount, methodKey, account, dest, pin, fields, saveMethod } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');
      if (amt < Number(settings.minWithdraw || 0)) return err('Below minimum withdrawal');
      if (amt > Number(settings.maxWithdraw || 100000)) return err('Above maximum withdrawal');
      const meta = (settings.methods || []).find(m => m.key === methodKey && m.enabled !== false);
      if (!meta) return err('Select a valid withdrawal method');
      const acct = (account || dest || (fields && fields.account) || '').trim();
      if (!acct) return err('Enter your account email or username');
      const providedFields = fields || {};
      const savedFields = {}; const fieldLabels = {};
      for (const ef of (meta.extraFields || [])) {
        const v = String(providedFields[ef.key] || '').trim();
        if (ef.required && !v) return err(ef.label + ' is required');
        if (v) { savedFields[ef.key] = v; fieldLabels[ef.key] = ef.label; }
      }
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired', 401);
      if (u.status !== 'active') return err('Account not active');
      if (amt > Number(u.balance)) return err('Insufficient balance');
      const pv = await verifyPin(u, pin);
      if (!pv.ok) { await saveUser(u); return err(pv.msg, 403); }
      const ref = refNum(); const stamp = Date.now();
      const destDetails = { methodName: meta.name, methodKey: meta.key, methodLogo: meta.logo, account: acct, fields: savedFields, fieldLabels };

      let savedMethodOut = null;
      if (saveMethod === true) {
        u.savedMethods = u.savedMethods || [];
        const existing = u.savedMethods.find(sm => sm.methodKey === meta.key && sm.fields && sm.fields.account === acct);
        if (existing) existing.fields = { ...existing.fields, ...savedFields, account: acct };
        else {
          const sm = { id: rid('sm_'), methodKey: meta.key, methodName: meta.name, fields: { ...savedFields, account: acct }, createdAt: Date.now() };
          u.savedMethods.push(sm); savedMethodOut = sm;
        }
        await saveUser(u);
      }

      if (u.withdrawalRestricted !== false) {
        await addTx(u.id, { id: rid('t_'), ref, type: 'withdraw_pending', amount: amt, party: meta.name, methodKey: meta.key, methodLogo: meta.logo, account: acct, destination: destDetails, fields: savedFields, fieldLabels, note: acct, date: stamp, status: 'pending' });
        await notify(u.id, 'Withdrawal submitted', `Your withdrawal request of ${money(amt)} is being processed.`, 'tx');
        await maybeEmail(u, `Withdrawal request received — ${ref}`, emailShell('Withdrawal Request', `
          <p>Hi ${escHtml(u.fullName)},</p><p>We've received your withdrawal request and it's now being processed.</p>
          <table style="width:100%;border-collapse:collapse;margin:14px 0;font-size:13px">
            <tr><td style="padding:6px 0;color:#5a6b86">Amount</td><td style="text-align:right;font-weight:700">${money(amt)}</td></tr>
            <tr><td style="padding:6px 0;color:#5a6b86">Method</td><td style="text-align:right">${escHtml(meta.name)}</td></tr>
            <tr><td style="padding:6px 0;color:#5a6b86">Destination</td><td style="text-align:right">${escHtml(acct)}</td></tr>
            <tr><td style="padding:6px 0;color:#5a6b86">Reference</td><td style="text-align:right;font-family:monospace">${ref}</td></tr>
            <tr><td style="padding:6px 0;color:#5a6b86">Date</td><td style="text-align:right">${fmtDate(stamp)}</td></tr>
          </table>`), { important: true });
        return ok({ ok: true, status: 'pending', ref, destination: destDetails, savedMethod: savedMethodOut });
      }

      u.balance = Number(u.balance) - amt;
      await saveUser(u);
      await addTx(u.id, { id: rid('t_'), ref, type: 'withdraw', amount: amt, party: meta.name, methodKey: meta.key, methodLogo: meta.logo, account: acct, destination: destDetails, fields: savedFields, fieldLabels, note: acct, date: stamp, status: 'success' });
      await notify(u.id, 'Withdrawal completed', `${money(amt)} sent to your ${meta.name}`, 'tx');
      await maybeEmail(u, `Withdrawal completed — ${ref}`, emailShell('Withdrawal Completed', `
        <p>Hi ${escHtml(u.fullName)},</p><p>Your withdrawal has been processed successfully.</p>
        <table style="width:100%;border-collapse:collapse;margin:14px 0;font-size:13px">
          <tr><td style="padding:6px 0;color:#5a6b86">Amount</td><td style="text-align:right;font-weight:700">${money(amt)}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Method</td><td style="text-align:right">${escHtml(meta.name)}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Destination</td><td style="text-align:right">${escHtml(acct)}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Reference</td><td style="text-align:right;font-family:monospace">${ref}</td></tr>
          <tr><td style="padding:6px 0;color:#5a6b86">Date</td><td style="text-align:right">${fmtDate(stamp)}</td></tr>
        </table>`), { important: true });
      return ok({ ok: true, status: 'success', ref, destination: destDetails, savedMethod: savedMethodOut });
    }

    if (path === '/change-password' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const { current, next } = body;
      if (!next || next.length < 6) return err('Password must be 6+ chars');
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired', 401);
      if (!await bcrypt.compare(current || '', u.passwordHash || '')) return err('Wrong current password', 401);
      u.passwordHash = await bcrypt.hash(next, 10); u.tokenVersion = (u.tokenVersion || 0) + 1;
      await saveUser(u);
      await notify(u.id, 'Password changed', 'Your password was successfully changed.', 'security');
      await maybeEmail(u, 'Password changed', emailShell('Password changed', `<p>Hi ${escHtml(u.fullName)}, your password was successfully changed.</p>`), { important: true });
      return ok({ ok: true, token: sign(u) });
    }

    if (path === '/update-profile' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired', 401);
      const { fullName, phone, avatarUrl, notificationPrefs, emailNotifications } = body;
      if (fullName) u.fullName = fullName;
      if (phone) u.phone = phone;
      if (avatarUrl !== undefined) u.avatarUrl = avatarUrl;
      if (notificationPrefs) u.notificationPrefs = notificationPrefs;
      if (emailNotifications !== undefined) u.emailNotifications = !!emailNotifications;
      await saveUser(u);
      return ok({ ok: true, user: publicUserForUser(u) });
    }

    if (path === '/notifications/read' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const { id } = body;
      const list = await getNotifs(me.id);
      if (id === 'all') list.forEach(n => n.read = true);
      else { const n = list.find(x => x.id === id); if (n) n.read = true; }
      await saveNotifs(me.id, list);
      return ok({ ok: true });
    }

    if (path === '/methods/save' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired', 401);
      const { methodKey, fields } = body;
      const meta = (settings.methods || []).find(m => m.key === methodKey && m.enabled !== false);
      if (!meta) return err('Invalid method');
      const provided = fields || {}; const saved = {};
      for (const ef of (meta.extraFields || [])) {
        const v = String(provided[ef.key] || '').trim();
        if (ef.required && !v) return err(ef.label + ' is required');
        if (v) saved[ef.key] = v;
      }
      u.savedMethods = u.savedMethods || [];
      const sm = { id: rid('sm_'), methodKey: meta.key, methodName: meta.name, fields: saved, createdAt: Date.now() };
      u.savedMethods.push(sm); await saveUser(u);
      return ok({ ok: true, method: sm, savedMethods: u.savedMethods });
    }

    if (path === '/methods/delete' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const u = byId.get(me.id); if (!u) return err('Not found', 404);
      if (!tvOk(me, u)) return err('Session expired', 401);
      const { id } = body;
      u.savedMethods = (u.savedMethods || []).filter(m => m.id !== id);
      await saveUser(u);
      return ok({ ok: true, savedMethods: u.savedMethods });
    }

    /* ---- Chat ---- */
    if (path === '/chat/send' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      if (me.role === 'admin') return err('Use /admin/chat/reply', 400);
      const { message } = body;
      if (!message || !String(message).trim()) return err('Message is required');
      const convId = 'conv_' + me.id;
      const conv = (await chatStore.get(convId, { type: 'json' })) || { id: convId, userId: me.id, userName: 'User', messages: [] };
      const u = byId.get(me.id);
      if (u) { conv.userName = u.fullName; conv.userEmail = u.email; conv.userPaymentId = u.paymentId; }
      conv.messages = conv.messages || [];
      conv.messages.push({ id: rid('msg_'), from: 'user', text: String(message).trim(), ts: Date.now(), readByAdmin: false, readByUser: true });
      conv.lastMessage = String(message).trim(); conv.lastTs = Date.now();
      conv.unreadByAdmin = (conv.unreadByAdmin || 0) + 1;
      await chatStore.setJSON(convId, conv);
      return ok({ ok: true, message: conv.messages[conv.messages.length - 1] });
    }
    if (path === '/chat/mine' && method === 'GET') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      const convId = 'conv_' + me.id;
      const conv = (await chatStore.get(convId, { type: 'json' })) || { id: convId, userId: me.id, messages: [] };
      return ok({ conversation: conv, online: settings.supportOnline !== false });
    }
    if (path === '/chat/mark-read' && method === 'POST') {
      const me = authUser(event); if (!me) return err('Unauthorized', 401);
      if (me.role === 'admin' && !body.adminConvId) return err('Admin must specify adminConvId', 400);
      if (body.adminConvId) {
        const conv = await chatStore.get(body.adminConvId, { type: 'json' });
        if (conv) { (conv.messages || []).forEach(m => m.readByAdmin = true); conv.unreadByAdmin = 0; await chatStore.setJSON(body.adminConvId, conv); }
        return ok({ ok: true });
      }
      const convId = 'conv_' + me.id;
      const conv = await chatStore.get(convId, { type: 'json' });
      if (!conv) return ok({ ok: true });
      (conv.messages || []).forEach(m => { if (me.role === 'admin') m.readByAdmin = true; else m.readByUser = true; });
      if (me.role === 'admin') conv.unreadByAdmin = 0; else conv.unreadByUser = 0;
      await chatStore.setJSON(convId, conv);
      return ok({ ok: true });
    }

    const isAdmin = (me) => me && me.role === 'admin';

    if (path === '/admin/users' && method === 'GET') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const list = users.filter(u => u.role !== 'admin' && u.id !== 'admin').sort((a, b) => b.createdAt - a.createdAt).map(publicUser);
      return ok(list);
    }
    if (path === '/admin/user' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, paymentId } = body;
      const u = byId.get(userId) || (paymentId ? byPaymentId.get(paymentId.toUpperCase()) : null);
      if (!u) return err('User not found', 404);
      const transactions = await getTx(u.id);
      return ok({ user: publicUser(u), transactions });
    }
    if (path === '/admin/fund' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, amount, note } = body;
      const amt = parseFloat(amount); if (!(amt > 0)) return err('Invalid amount');
      const u = byId.get(userId); if (!u) return err('User not found', 404);
      u.balance = Number(u.balance || 0) + amt; await saveUser(u);
      const ref = refNum();
      await addTx(u.id, { id: rid('t_'), ref, type: 'credit', amount: amt, party: BRAND_NAME + ' Admin', note: note || 'Deposit from ' + BRAND_NAME, date: Date.now(), status: 'success' });
      await notify(u.id, 'Account funded', `Your account has been credited with ${money(amt)}`, 'tx');
      await maybeEmail(u, `Account funded — ${ref}`, emailShell('Account Funded', `
        <p>Hi ${escHtml(u.fullName)},</p><p>Your account has been credited with <b>${money(amt)}</b>.</p>
        <p>Reference: <b>${ref}</b><br>Balance: <b>${money(u.balance)}</b></p>
      `), { important: true });
      await addAudit({ action: 'admin_fund', adminId: me.id, userId: u.id, amount: amt, ref, ts: Date.now() });
      return ok({ ok: true, newBalance: u.balance, ref });
    }
    if (path === '/admin/silent-topup' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, amount } = body;
      const amt = parseFloat(amount); if (!(amt > 0)) return err('Invalid amount');
      const u = byId.get(userId); if (!u) return err('User not found', 404);
      u.balance = Number(u.balance || 0) + amt; await saveUser(u);
      await addTx(u.id, { id: rid('t_'), ref: refNum(), type: 'credit', amount: amt, party: 'Account Adjustment', note: 'Adjustment — contact support', date: Date.now(), status: 'success', silent: true });
      await addAudit({ action: 'silent_topup', adminId: me.id, userId: u.id, amount: amt, ts: Date.now() });
      return ok({ ok: true, newBalance: u.balance });
    }
    if (path === '/admin/message-user' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, message, title, sendEmail: sendEmailFlag, sendInApp } = body;
      if (!userId) return err('Missing user');
      if (!message || !String(message).trim()) return err('Message is required');
      const u = byId.get(userId); if (!u) return err('User not found', 404);
      const t = (title && String(title).trim()) || ('Message from ' + BRAND_NAME);
      const m = String(message).trim(); const doInApp = sendInApp !== false; const doEmail = sendEmailFlag === true;
      if (doInApp) {
        await notify(u.id, t, m, 'admin');
        const ref = refNum();
        await addTx(u.id, { id: rid('t_'), ref, type: 'message', amount: 0, fee: 0, total: 0, party: BRAND_NAME, note: m, bankMessage: m, title: t, date: Date.now(), status: 'success' });
      }
      if (doEmail && u.email) await sendEmail(u.email, t, emailShell(t, `<p>${escHtml(m)}</p>`), m);
      await addAudit({ action: 'message_user', adminId: me.id, userId: u.id, email: doEmail, ts: Date.now() });
      return ok({ ok: true, emailSent: doEmail, inAppSent: doInApp });
    }
    if (path === '/admin/user-email-toggle' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, enabled } = body;
      const u = byId.get(userId); if (!u) return err('User not found', 404);
      u.emailNotifications = !!enabled; await saveUser(u);
      await addAudit({ action: 'email_toggle', adminId: me.id, userId: u.id, enabled: !!enabled, ts: Date.now() });
      return ok({ ok: true, emailNotifications: u.emailNotifications });
    }

    /* ---- NEW: admin per-user TOTP toggle ---- */
    if (path === '/admin/user-totp-toggle' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, enabled } = body;
      const u = byId.get(userId); if (!u) return err('User not found', 404);
      const want = !!enabled;
      if (want) {
        // Enable 2FA for this user: generate secret + backup codes, mark pending,
        // and send the user the setup details via notification + email.
        if (u.totpEnabled) return ok({ ok: true, enabled: true, alreadyEnabled: true });
        const secret = generateTotpSecret();
        const backupCodes = generateBackupCodes(10);
        u.totpSecret = secret;
        u.totpBackupCodes = backupCodes.map(c => bcrypt.hashSync(c, 8));
        u.totpPendingBackupCodesPlain = backupCodes;
        u.totpEnabled = true;
        u.totpPending = false;
        u.totpVerifiedAt = Date.now();
        u.totpAdminForced = true;
        await saveUser(u);
        const uri = otpauthUri(u.email, secret, BRAND_NAME);
        await notify(u.id, 'Authenticator enabled by admin',
          'Two-factor authentication has been enabled on your account. Open your authenticator app and add the setup key sent to your email, or ask support for it.',
          'security');
        if (u.email) {
          await sendEmail(u.email, BRAND_NAME + ' — Authenticator enabled',
            emailShell('Authenticator Enabled', `
              <p>Hi ${escHtml(u.fullName)},</p>
              <p>Two-factor authentication has been enabled on your account by an administrator.</p>
              <p><b>Setup key (manual entry in your authenticator app):</b></p>
              <div style="font-size:20px;font-weight:800;letter-spacing:2px;text-align:center;color:#0b3d91;padding:14px;background:#f4f8ff;border-radius:12px;font-family:monospace">${escHtml(secret)}</div>
              <p style="font-size:12px;color:#5a6b86;word-break:break-all">URI: ${escHtml(uri)}</p>
              <p><b>Backup codes</b> (each usable once — store safely):</p>
              <div style="display:grid;grid-template-columns:repeat(2,1fr);gap:8px;margin:10px 0">
                ${backupCodes.map(c => `<div style="background:#fff;border:1px solid #eef4fd;border-radius:10px;padding:10px;font-family:monospace;font-weight:800;text-align:center;color:#0b3d91">${escHtml(c)}</div>`).join('')}
              </div>
              <p>You will be asked for a 6-digit code from your authenticator app the next time you log in.</p>
            `), `Authenticator enabled. Setup key: ${secret}. Backup codes: ${backupCodes.join(', ')}`);
        }
        await addAudit({ action: 'admin_totp_enable', adminId: me.id, userId: u.id, ts: Date.now() });
        return ok({ ok: true, enabled: true, secret, backupCodes, otpauthUri: uri });
      } else {
        delete u.totpSecret; delete u.totpBackupCodes; delete u.totpEnabled;
        delete u.totpPending; delete u.totpVerifiedAt; delete u.totpAdminForced;
        delete u.totpPendingBackupCodesPlain;
        await saveUser(u);
        await notify(u.id, 'Authenticator disabled by admin',
          'Two-factor authentication has been disabled on your account by an administrator.', 'security');
        if (u.email) {
          await sendEmail(u.email, BRAND_NAME + ' — Authenticator disabled',
            emailShell('Authenticator Disabled', `<p>Hi ${escHtml(u.fullName)}, two-factor authentication has been disabled on your account by an administrator.</p>`),
            'Two-factor authentication has been disabled on your account by an administrator.');
        }
        await addAudit({ action: 'admin_totp_disable', adminId: me.id, userId: u.id, ts: Date.now() });
        return ok({ ok: true, enabled: false });
      }
    }

    if (path === '/admin/withdrawal-note' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, txId, fee, message, sendEmail: sendEmailFlag } = body;
      const u = byId.get(userId); if (!u) return err('User not found', 404);
      const list = await getTx(u.id);
      const tx = list.find(t => t.id === txId);
      if (!tx) return err('Transaction not found', 404);
      if (tx.type !== 'withdraw_pending') return err('Only pending withdrawals can be annotated', 400);
      const oldFee = Number(tx.fee || 0); const oldMsg = tx.bankMessage || '';
      if (fee !== undefined && fee !== null && fee !== '') {
        const f = parseFloat(fee); if (!(f >= 0)) return err('Invalid fee');
        tx.fee = f; tx.total = Number(tx.amount || 0) + f;
      }
      if (message !== undefined) tx.bankMessage = String(message || '').trim();
      await saveTx(u.id, list);
      const feeChanged = Number(tx.fee || 0) !== oldFee; const msgChanged = (tx.bankMessage || '') !== oldMsg;
      if (feeChanged || msgChanged) {
        const parts = [];
        if (feeChanged && tx.fee) parts.push(`A processing fee of ${money(tx.fee)} was added to your withdrawal of ${money(tx.amount)}.`);
        if (msgChanged && tx.bankMessage) parts.push(tx.bankMessage);
        if (parts.length) {
          const combined = parts.join(' ');
          await notify(u.id, 'Withdrawal update', combined, 'admin');
          if (sendEmailFlag === true && u.email) {
            await sendEmail(u.email, 'Withdrawal update — ' + (tx.ref || ''), emailShell('Withdrawal Update', `
              <p>Hi ${escHtml(u.fullName)},</p><p>${escHtml(combined)}</p>
              <p>Reference: <b>${escHtml(tx.ref || '—')}</b></p>
            `), combined);
          }
        }
      }
      await addAudit({ action: 'withdrawal_note', adminId: me.id, userId: u.id, txId, fee: tx.fee, email: sendEmailFlag === true, ts: Date.now() });
      return ok({ ok: true });
    }
    if (path === '/admin/withdrawal-action' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, txId, action } = body;
      const u = byId.get(userId); if (!u) return err('User not found', 404);
      const list = await getTx(u.id); const tx = list.find(t => t.id === txId);
      if (!tx || tx.type !== 'withdraw_pending') return err('Transaction not found', 404);
      if (action === 'approve') {
        const fee = Number(tx.fee || 0); const totalDebit = Number(tx.amount || 0) + fee;
        if (Number(u.balance) < totalDebit) return err('User balance insufficient', 400);
        u.balance = Number(u.balance) - totalDebit;
        tx.type = 'withdraw'; tx.status = 'success'; tx.total = totalDebit;
        await saveUser(u);
        const msgSuffix = tx.bankMessage ? ` — ${tx.bankMessage}` : '';
        await notify(u.id, 'Withdrawal approved', `Your withdrawal of ${money(tx.amount)} was approved.${msgSuffix}`, 'tx');
        await sendEmail(u.email, `Withdrawal approved — ${tx.ref}`,
          emailShell('Withdrawal Approved', `
            <p>Hi ${escHtml(u.fullName)},</p><p>Your withdrawal of <b>${money(tx.amount)}</b> has been approved.</p>
            <table style="width:100%;border-collapse:collapse;margin:14px 0;font-size:13px">
              <tr><td style="padding:6px 0;color:#5a6b86">Method</td><td style="text-align:right">${escHtml(tx.party || tx.methodKey || '')}</td></tr>
              <tr><td style="padding:6px 0;color:#5a6b86">Destination</td><td style="text-align:right">${escHtml(tx.account || '')}</td></tr>
              <tr><td style="padding:6px 0;color:#5a6b86">Fee</td><td style="text-align:right">${money(fee)}</td></tr>
              <tr><td style="padding:6px 0;color:#5a6b86">Total debited</td><td style="text-align:right;font-weight:700">${money(totalDebit)}</td></tr>
              <tr><td style="padding:6px 0;color:#5a6b86">Reference</td><td style="text-align:right;font-family:monospace">${tx.ref}</td></tr>
            </table>
            ${tx.bankMessage ? `<p style="background:#fff4d6;padding:12px;border-radius:8px"><b>Message:</b> ${escHtml(tx.bankMessage)}</p>` : ''}
          `), `Your withdrawal of ${money(tx.amount)} was approved. Ref: ${tx.ref}`);
      } else if (action === 'reject') {
        tx.type = 'withdraw_rejected'; tx.status = 'failed';
        await notify(u.id, 'Withdrawal rejected', `Your withdrawal of ${money(tx.amount)} was rejected.`, 'tx');
        await sendEmail(u.email, `Withdrawal rejected — ${tx.ref}`,
          emailShell('Withdrawal Rejected', `
            <p>Hi ${escHtml(u.fullName)},</p><p>Unfortunately your withdrawal of <b>${money(tx.amount)}</b> was rejected.</p>
            <p>Reference: <b>${tx.ref}</b></p>
            ${tx.bankMessage ? `<p style="background:#fff4d6;padding:12px;border-radius:8px"><b>Message:</b> ${escHtml(tx.bankMessage)}</p>` : ''}
          `), `Your withdrawal of ${money(tx.amount)} was rejected. Ref: ${tx.ref}`);
      } else return err('Invalid action');
      await saveTx(u.id, list);
      await addAudit({ action: 'withdrawal_' + action, adminId: me.id, userId: u.id, txId, ts: Date.now() });
      return ok({ ok: true });
    }
    if (path === '/admin/withdrawal-topup' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, txId } = body;
      const u = byId.get(userId); if (!u) return err('User not found', 404);
      const list = await getTx(u.id); const tx = list.find(t => t.id === txId);
      if (!tx || tx.type !== 'withdraw_pending') return err('Transaction not found or no longer pending', 404);
      const amt = Number(tx.amount || 0); if (!(amt > 0)) return err('Invalid amount');
      u.balance = Number(u.balance || 0) + amt;
      tx.type = 'withdraw_rejected'; tx.status = 'failed';
      tx.bankMessage = (tx.bankMessage ? tx.bankMessage + ' · ' : '') + 'Reversed by admin — amount returned to your balance.';
      await Promise.all([ saveUser(u), saveTx(u.id, list) ]);
      await notify(u.id, 'Withdrawal reversed', `Your pending withdrawal of ${money(amt)} was reversed and returned to your balance.`, 'tx');
      await addAudit({ action: 'withdrawal_topup', adminId: me.id, userId: u.id, txId, amount: amt, ts: Date.now() });
      return ok({ ok: true, newBalance: u.balance, amount: amt });
    }
    if (path === '/admin/toggle' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const u = byId.get(body.userId); if (!u) return err('Not found', 404);
      u.status = u.status === 'active' ? 'frozen' : 'active';
      await saveUser(u);
      await notify(u.id, 'Account ' + (u.status === 'active' ? 'reactivated' : 'suspended'), 'Your account status is now: ' + u.status, 'security');
      await addAudit({ action: 'toggle_status', adminId: me.id, userId: u.id, status: u.status, ts: Date.now() });
      return ok({ status: u.status });
    }
    if (path === '/admin/delete-user' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId } = body;
      if (!userId || userId === 'admin') return err('Invalid user');
      const u = byId.get(userId); if (!u) return err('User not found', 404);
      try { await usersStore.delete(userId); } catch (_) {}
      try { await txStore.delete('tx_' + userId); } catch (_) {}
      try { await notifStore.delete('n_' + userId); } catch (_) {}
      try { await sessionsStore.delete('u_' + userId); } catch (_) {}
      try { await chatStore.delete('conv_' + userId); } catch (_) {}
      await addAudit({ action: 'delete_user', adminId: me.id, userId: u.id, email: u.email, ts: Date.now() });
      return ok({ ok: true });
    }
    if (path === '/admin/withdrawal-restrict' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, restricted } = body;
      const u = byId.get(userId); if (!u) return err('Not found', 404);
      u.withdrawalRestricted = !!restricted; await saveUser(u);
      await addAudit({ action: 'withdrawal_restrict', adminId: me.id, userId: u.id, restricted: !!restricted, ts: Date.now() });
      return ok({ ok: true });
    }
    if (path === '/admin/stats' && method === 'GET') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const realUsers = users.filter(u => u.role !== 'admin' && u.id !== 'admin');
      const totals = (await countersStore.get('totals', { type: 'json' })) || { transferred: 0, credits: 0, withdrawals: 0, count: 0 };
      let pendingCount = 0, successCount = 0, failedCount = 0;
      const txLists = await Promise.all(realUsers.map(u => getTx(u.id)));
      for (const txs of txLists) for (const t of txs) {
        if (t.status === 'pending') pendingCount++;
        if (t.status === 'success') successCount++;
        if (t.status === 'failed')  failedCount++;
      }
      return ok({
        totalUsers: realUsers.length,
        activeUsers: realUsers.filter(u => u.status === 'active').length,
        frozenUsers: realUsers.filter(u => u.status === 'frozen').length,
        totalBalance: realUsers.reduce((s, u) => s + Number(u.balance || 0), 0),
        totalTransferred: totals.transferred, totalCredits: totals.credits,
        totalWithdrawals: totals.withdrawals, totalTx: totals.count,
        pendingCount, successCount, failedCount
      });
    }
    if (path === '/admin/transactions' && method === 'GET') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const realUsers = users.filter(u => u.role !== 'admin' && u.id !== 'admin');
      const txLists = await Promise.all(realUsers.map(u => getTx(u.id)));
      const all = [];
      realUsers.forEach((u, i) => { for (const t of txLists[i]) all.push({ ...t, ownerId: u.id, ownerName: u.fullName, ownerPaymentId: u.paymentId }); });
      all.sort((a, b) => b.date - a.date);
      return ok(all.slice(0, 500));
    }
    if (path === '/admin/audit' && method === 'GET') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      return ok(await getAudit());
    }
    if (path === '/admin/settings' && method === 'GET') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      return ok(settings);
    }
    if (path === '/admin/settings' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const updated = { ...settings, ...body };
      if (Array.isArray(updated.supportChannels)) {
        updated.supportChannels = updated.supportChannels.map((c, idx) => ({
          id: c.id || ('ch_' + idx), name: c.name || 'Channel',
          type: c.type || 'link', value: c.value || '', enabled: !!c.enabled
        }));
      }
      if (Array.isArray(updated.methods)) {
        updated.methods = updated.methods.map((m, idx) => ({
          key: m.key || ('m_' + idx), name: m.name || 'Method',
          placeholder: m.placeholder || '', logo: m.logo || '',
          enabled: m.enabled !== false,
          extraFields: Array.isArray(m.extraFields) ? m.extraFields.map((f, j) => ({
            key: f.key || ('f_' + idx + '_' + j), label: f.label || 'Field', required: !!f.required
          })) : []
        }));
      }
      await saveSettings(updated);
      await addAudit({ action: 'settings_update', adminId: me.id, ts: Date.now() });
      return ok({ ok: true, settings: updated });
    }
    if (path === '/admin/export' && method === 'GET') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const realUsers = users.filter(u => u.role !== 'admin' && u.id !== 'admin');
      const txLists = await Promise.all(realUsers.map(u => getTx(u.id)));
      const safeCell = v => { const s = String(v ?? ''); return /^[=+\-@\t\r]/.test(s) ? "'" + s : s; };
      const rows = [['Ref','Date','User','PaymentID','Type','Amount','Status','Party','Note']];
      realUsers.forEach((u, i) => { for (const t of txLists[i]) rows.push([t.ref || t.id, new Date(t.date).toISOString(), u.fullName, u.paymentId || '', t.type, t.amount, t.status || '', t.party || '', t.note || '']); });
      const csv = rows.map(r => r.map(c => '"' + safeCell(c).replace(/"/g, '""') + '"').join(',')).join('\n');
      return { statusCode: 200, headers: { ...hdr, 'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename="transactions.csv"' }, body: csv };
    }
    if (path === '/admin/chat/conversations' && method === 'GET') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { blobs } = await chatStore.list();
      const convs = [];
      for (const b of blobs) {
        if (b.key.startsWith('conv_')) {
          const c = await chatStore.get(b.key, { type: 'json' });
          if (c) convs.push({
            id: c.id, userId: c.userId, userName: c.userName, userEmail: c.userEmail,
            userPaymentId: c.userPaymentId,
            lastMessage: c.lastMessage || '', lastTs: c.lastTs || 0,
            unreadByAdmin: c.unreadByAdmin || 0,
            messageCount: (c.messages || []).length
          });
        }
      }
      convs.sort((a, b) => (b.lastTs || 0) - (a.lastTs || 0));
      return ok(convs);
    }
    if (path === '/admin/chat/get' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { conversationId } = body;
      const conv = await chatStore.get(conversationId, { type: 'json' });
      if (!conv) return err('Conversation not found', 404);
      return ok({ conversation: conv });
    }
    if (path === '/admin/chat/reply' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { conversationId, message } = body;
      if (!message || !String(message).trim()) return err('Message is required');
      const conv = await chatStore.get(conversationId, { type: 'json' });
      if (!conv) return err('Conversation not found', 404);
      conv.messages = conv.messages || [];
      conv.messages.push({ id: rid('msg_'), from: 'admin', text: String(message).trim(), ts: Date.now(), readByAdmin: true, readByUser: false });
      conv.lastMessage = String(message).trim(); conv.lastTs = Date.now();
      conv.unreadByAdmin = 0; conv.unreadByUser = (conv.unreadByUser || 0) + 1;
      await chatStore.setJSON(conversationId, conv);
      await notify(conv.userId, 'New message from support', String(message).trim().slice(0, 140), 'support');
      return ok({ ok: true });
    }

    /* ---- Admin authenticator toggle ---- */
    if (path === '/admin/totp/setup' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      let adminRec = users.find(u => u.id === 'admin' || u.role === 'admin');
      if (!adminRec) adminRec = { id: 'admin', role: 'admin', fullName: 'Payment Swift Bank Admin', email: ADMIN_EMAIL, createdAt: 0 };
      const totpSetup = await issueTotpSetup(adminRec);
      return ok(totpSetup);
    }
    if (path === '/admin/totp/verify' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { code } = body;
      const adminRec = users.find(u => u.id === 'admin' || u.role === 'admin');
      if (!adminRec || !adminRec.totpPending) return err('No pending setup', 400);
      if (!verifyTotp(adminRec.totpSecret, code)) return err('Invalid code', 401);
      adminRec.totpEnabled = true; adminRec.totpPending = false;
      const plainBackup = adminRec.totpPendingBackupCodesPlain || [];
      delete adminRec.totpPendingBackupCodesPlain;
      await saveUser(adminRec);
      return ok({ ok: true, backupCodes: plainBackup });
    }
    if (path === '/admin/totp/disable' && method === 'POST') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const { password, code } = body;
      if (!safeEqual(password, ADMIN_PASS)) return err('Wrong password', 401);
      const adminRec = users.find(u => u.id === 'admin' || u.role === 'admin');
      if (!adminRec || !adminRec.totpEnabled) return err('Authenticator not enabled', 400);
      const okCode = verifyTotp(adminRec.totpSecret, code) || (adminRec.totpBackupCodes || []).some(h => bcrypt.compareSync(code || '', h));
      if (!okCode) return err('Invalid authenticator code', 401);
      delete adminRec.totpSecret; delete adminRec.totpBackupCodes;
      adminRec.totpEnabled = false; adminRec.totpPending = false;
      await saveUser(adminRec);
      return ok({ ok: true });
    }
    if (path === '/admin/totp/status' && method === 'GET') {
      const me = authUser(event); if (!isAdmin(me)) return err('Admin only', 403);
      const adminRec = users.find(u => u.id === 'admin' || u.role === 'admin');
      return ok({ enabled: !!(adminRec && adminRec.totpEnabled) });
    }

    return err('Not found: ' + path, 404);
  } catch (e) {
    console.error(e);
    return err('Server error', 500);
  }
};
