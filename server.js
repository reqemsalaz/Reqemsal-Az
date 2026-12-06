const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const dns = require('dns').promises;
const fs = require('fs');
const path = require('path');
const nodemailer = require('nodemailer');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'reqemsalazoffical@yahoo.com').toLowerCase();
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '465282568396-l18efbovg8m99umv5lmj2ua58m5lgb2m.apps.googleusercontent.com';
const TOKEN_SECRET = process.env.TOKEN_SECRET || 'reqemsalaz-stable-secret-2026';
function signToken(payload) {
  const data = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 1000 * 60 * 60 * 24 * 30 })).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}
function verifyToken(token) {
  try {
    const [data, sig] = String(token || '').split('.');
    if (!data || !sig) return null;
    const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
    if (sig !== expected) return null;
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (parsed.exp && Date.now() > parsed.exp) return null;
    return parsed;
  } catch { return null; }
}

const ADMIN_PASSWORDS = [process.env.ADMIN_PASS || 'reqemsalazoficce2026.', 'reqemsalazoficce2026'];

const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

function readDb() {
  try {
    if (!fs.existsSync(DB_FILE)) return { users: {}, sessions: {}, orders: [], reviews: [] };
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  } catch {
    return { users: {}, sessions: {}, orders: [], reviews: [] };
  }
}
function writeDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), 'utf8');
}

function hashPassword(pass, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(pass, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(pass, stored) {
  const [salt, key] = (stored || '').split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(pass, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(key, 'hex'), Buffer.from(derived, 'hex'));
}

function isValidGmailFormat(em) {
  if (!/^[a-z0-9][a-z0-9._]{2,28}[a-z0-9]@gmail\.com$/i.test(em)) return false;
  if (em.includes('..')) return false;
  const local = em.split('@')[0];
  if (!/[a-z]{2,}/i.test(local)) return false;
  if (/^(test|fake|qwerty|asdf|admin|demo|null|none|1234)/i.test(local)) return false;
  return true;
}

function getTransporter() {
  if (!process.env.SMTP_USER || !process.env.SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: process.env.SMTP_HOST || 'smtp.mail.yahoo.com',
    port: Number(process.env.SMTP_PORT || 465),
    secure: Number(process.env.SMTP_PORT || 465) === 465,
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  });
}

app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.static(__dirname));
app.get('/', (_req, res) => {
  const pubIdx = path.join(__dirname, 'public', 'index.html');
  const rootIdx = path.join(__dirname, 'index.html');
  const hasPub = fs.existsSync(pubIdx);
  const hasRoot = fs.existsSync(rootIdx);
  if (hasPub && hasRoot) {
    const pubTime = fs.statSync(pubIdx).mtimeMs;
    const rootTime = fs.statSync(rootIdx).mtimeMs;
    return res.sendFile(rootTime > pubTime ? rootIdx : pubIdx);
  }
  if (hasPub) return res.sendFile(pubIdx);
  if (hasRoot) return res.sendFile(rootIdx);
  return res.status(404).send('index.html tapılmadı — index.html faylını GitHub-a yükləyin.');
});

function authMiddleware(req, res, next) {
  const hdr = req.headers.authorization || '';
  const token = hdr.startsWith('Bearer ') ? hdr.slice(7).trim() : '';
  if (!token) { req.user = null; return next(); }
  const db = readDb();
  let sess = db.sessions[token];
  if (!sess) {
    const verified = verifyToken(token);
    if (verified && verified.email) sess = verified;
  }
  if (!sess) { req.user = null; return next(); }
  if (sess.email === ADMIN_EMAIL) {
    const adminSettings = (db.users[ADMIN_EMAIL] && db.users[ADMIN_EMAIL].settings) || {};
    req.user = { name: 'Admin', email: ADMIN_EMAIL, isAdmin: true, isVip: true, settings: adminSettings };
    return next();
  }
  let u = db.users[sess.email];
  if (!u && sess.email) {
    u = { name: sess.name || sess.email.split('@')[0], email: sess.email, googleVerified: true, isVip: false, settings: {} };
    db.users[sess.email] = u;
    writeDb(db);
  }
  if (!u) { req.user = null; return next(); }
  req.user = { name: u.name, email: u.email, isAdmin: false, isVip: !!u.isVip, settings: u.settings || {} };
  next();
}
app.use(authMiddleware);

app.get('/api/health', (_req, res) => res.json({ ok: true, server: 'reqemsal-az' }));

function isValidFullName(raw) {
  const cleaned = String(raw || '').trim().replace(/\s+/g, ' ');
  if (!cleaned || cleaned.length < 5 || cleaned.length > 50) return false;
  if (/\d|_/.test(cleaned)) return false;
  if (!/^[A-Za-zƏəÖöÜüÇçŞşĞğİıА-Яа-яЁё\s-]+$/.test(cleaned)) return false;
  const words = cleaned.split(' ').filter(Boolean);
  if (words.length < 2) return false;
  const bad = new Set(['admin', 'test', 'user', 'guest', 'boss', 'king', 'kral', 'anonim', 'anonymous', 'qwerty', 'asdf', 'asdfg', 'zxcv', 'null', 'none', 'salam', 'abc', 'pro', 'vip', 'gamer', 'hacker', 'noob', 'lord', 'legend', 'unknown', 'nick', 'nickname', 'leqeb']);
  for (const w of words) {
    if (w.length < 2) return false;
    if (/(.)\1\1/i.test(w)) return false;
    if (bad.has(w.toLowerCase())) return false;
  }
  return true;
}

app.post('/api/auth/register', async (req, res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '').trim();

  if (!isValidFullName(name)) {
    return res.status(400).json({ error: 'Həqiqi ad və soyadınızı yazın (məs: Aysel Məmmədova). Ləqəb və rəqəm qəbul olunmur!' });
  }
  if (!isValidGmailFormat(email)) {
    return res.status(400).json({ error: 'Yalnız həqiqi @gmail.com ünvanı daxil edin!' });
  }
  if (password.length < 6 || /^[.\s]+$/.test(password)) {
    return res.status(400).json({ error: 'Şifrə ən azı 6 simvoldan ibarət olmalıdır!' });
  }
  try {
    const mx = await dns.resolveMx('gmail.com');
    if (!mx || !mx.length) return res.status(400).json({ error: 'Gmail DNS yoxlaması uğursuz oldu.' });
  } catch {}

  const db = readDb();
  if (email === ADMIN_EMAIL || db.users[email]) {
    return res.status(409).json({ error: 'Bu e-poçt artıq qeydiyyatdan keçib!' });
  }
  db.users[email] = {
    name,
    email,
    passwordHash: hashPassword(password),
    isVip: false,
    settings: req.body.settings || {},
    createdAt: new Date().toISOString(),
  };
  const token = signToken({ email, name: u.name, isAdmin: false });
  db.sessions[token] = { email, createdAt: Date.now() };
  writeDb(db);

  res.json({ token, user: { name, email, isAdmin: false, isVip: false, settings: db.users[email].settings } });
});

app.post('/api/auth/login', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '').trim();
  const db = readDb();

  if (email === ADMIN_EMAIL && ADMIN_PASSWORDS.includes(password)) {
    const token = signToken({ email: ADMIN_EMAIL, name: 'Admin', isAdmin: true });
    db.sessions[token] = { email: ADMIN_EMAIL, createdAt: Date.now() };
    writeDb(db);
    const adminSettings = (db.users[ADMIN_EMAIL] && db.users[ADMIN_EMAIL].settings) || {};
    return res.json({ token, user: { name: 'Admin', email: ADMIN_EMAIL, isAdmin: true, isVip: true, settings: adminSettings } });
  }

  const u = db.users[email];
  if (!u || !verifyPassword(password, u.passwordHash)) {
    return res.status(401).json({ error: 'E-poçt və ya şifrə yanlışdır!' });
  }
  const token = signToken({ email, name: u.name, isAdmin: false });
  db.sessions[token] = { email, createdAt: Date.now() };
  writeDb(db);
  res.json({ token, user: { name: u.name, email: u.email, isAdmin: false, isVip: !!u.isVip, settings: u.settings || {} } });
});


app.post('/api/auth/google', async (req, res) => {
  try {
    const credential = String(req.body.credential || '').trim();
    const accessToken = String(req.body.accessToken || '').trim();
    let email = '';
    let name = '';
    if (accessToken) {
      const tRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?access_token=${encodeURIComponent(accessToken)}`);
      if (!tRes.ok) return res.status(401).json({ error: 'Google təsdiqi uğursuz oldu!' });
      const tInfo = await tRes.json();
      if (tInfo.aud !== GOOGLE_CLIENT_ID) {
        return res.status(401).json({ error: 'Google hesabı təsdiqlənmədi!' });
      }
      const uRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (!uRes.ok) return res.status(401).json({ error: 'Google profil məlumatı alınmadı!' });
      const uInfo = await uRes.json();
      if (!uInfo.email || (uInfo.email_verified !== true && uInfo.email_verified !== 'true')) {
        return res.status(401).json({ error: 'Google hesabı təsdiqlənmədi!' });
      }
      email = String(uInfo.email).trim().toLowerCase();
      name = String(uInfo.name || email.split('@')[0]).trim();
    } else {
      if (!credential) return res.status(400).json({ error: 'Google token boşdur!' });
      const gRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`);
      if (!gRes.ok) return res.status(401).json({ error: 'Google təsdiqi uğursuz oldu!' });
      const info = await gRes.json();
      if (info.aud !== GOOGLE_CLIENT_ID || (info.email_verified !== 'true' && info.email_verified !== true)) {
        return res.status(401).json({ error: 'Google hesabı təsdiqlənmədi!' });
      }
      email = String(info.email || '').trim().toLowerCase();
      name = String(info.name || email.split('@')[0]).trim();
    }
    const db = readDb();

    if (email === ADMIN_EMAIL) {
      const token = signToken({ email: ADMIN_EMAIL, name: 'Admin', isAdmin: true });
      db.sessions[token] = { email: ADMIN_EMAIL, createdAt: Date.now() };
      writeDb(db);
      const adminSettings = (db.users[ADMIN_EMAIL] && db.users[ADMIN_EMAIL].settings) || {};
      return res.json({ token, user: { name: 'Admin', email: ADMIN_EMAIL, isAdmin: true, isVip: true, settings: adminSettings } });
    }

    if (!db.users[email]) {
      db.users[email] = {
        name,
        email,
        googleVerified: true,
        isVip: false,
        settings: req.body.settings || {},
        createdAt: new Date().toISOString(),
      };
    }
    const token = signToken({ email, name: (db.users[email] && db.users[email].name) || name, isAdmin: false });
    db.sessions[token] = { email, createdAt: Date.now() };
    writeDb(db);
    const u = db.users[email];
    res.json({ token, user: { name: u.name, email: u.email, isAdmin: false, isVip: !!u.isVip, settings: u.settings || {} } });
  } catch (err) {
    res.status(500).json({ error: 'Google giriş xətası' });
  }
});

app.get('/api/auth/me', (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
  res.json({ user: req.user });
});

app.put('/api/settings', (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
  const db = readDb();
  if (!db.users[req.user.email]) {
    db.users[req.user.email] = { name: req.user.name, email: req.user.email, isVip: req.user.isVip, settings: {} };
  }
  db.users[req.user.email].settings = req.body.settings || {};
  writeDb(db);
  res.json({ ok: true });
});

app.get('/api/orders', (req, res) => {
  const db = readDb();
  if (!req.user) return res.json({ orders: [] });
  if (req.user.isAdmin) return res.json({ orders: db.orders });
  return res.json({ orders: db.orders.filter((o) => o.ownerEmail === req.user.email) });
});

app.post('/api/orders', async (req, res) => {
  const db = readDb();
  const order = {
    id: Date.now(),
    ownerEmail: req.user ? req.user.email : 'guest',
    service: String(req.body.service || ''),
    name: String(req.body.name || ''),
    phone: String(req.body.phone || ''),
    urgency: String(req.body.urgency || ''),
    details: String(req.body.details || ''),
    date: new Date().toLocaleDateString('az-AZ'),
    status: 'Gözləmədə',
  };
  db.orders.unshift(order);
  writeDb(db);

  const mailer = getTransporter();
  if (mailer) {
    try {
      await mailer.sendMail({
        from: process.env.SMTP_USER,
        to: ADMIN_EMAIL,
        subject: `Rəqəmsal Az — Yeni Sifariş: ${order.service}`,
        text: `Xidmət: ${order.service}\nAd: ${order.name}\nTelefon: ${order.phone}\nMüddət: ${order.urgency}\nQeyd: ${order.details}`,
      });
    } catch {}
  }
  res.json({ ok: true, order });
});

app.patch('/api/orders/:id', (req, res) => {
  if (!req.user || !req.user.isAdmin) return res.status(403).json({ error: 'Admin only' });
  const id = Number(req.params.id);
  const db = readDb();
  db.orders = db.orders.map((o) => o.id === id ? { ...o, status: o.status === 'Tamamlandı' ? 'Gözləmədə' : 'Tamamlandı' } : o);
  writeDb(db);
  res.json({ ok: true });
});


app.post('/api/orders/:id/cancel', (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Giriş tələb olunur!' });
  const id = Number(req.params.id);
  const db = readDb();
  const target = (db.orders || []).find((o) => o.id === id);
  if (!target) return res.status(404).json({ error: 'Sifariş tapılmadı!' });
  if (!req.user.isAdmin && target.ownerEmail !== req.user.email) {
    return res.status(403).json({ error: 'Bu sifarişi ləğv etmək icazəniz yoxdur!' });
  }
  if (target.status !== 'Gözləmədə') {
    return res.status(400).json({ error: 'Yalnız gözləmədə olan sifariş ləğv edilə bilər!' });
  }
  db.orders = db.orders.map((o) => o.id === id ? { ...o, status: 'Ləğv edildi' } : o);
  writeDb(db);
  res.json({ ok: true });
});

app.delete('/api/orders/:id', (req, res) => {
  if (!req.user || !req.user.isAdmin) return res.status(403).json({ error: 'Admin only' });
  const id = Number(req.params.id);
  const db = readDb();
  db.orders = db.orders.filter((o) => o.id !== id);
  writeDb(db);
  res.json({ ok: true });
});

app.delete('/api/orders', (req, res) => {
  if (!req.user || !req.user.isAdmin) return res.status(403).json({ error: 'Admin only' });
  const db = readDb();
  db.orders = [];
  writeDb(db);
  res.json({ ok: true });
});

app.get('/api/admin/users', (req, res) => {
  if (!req.user || !req.user.isAdmin) return res.status(403).json({ error: 'Admin only' });
  const db = readDb();
  const list = Object.values(db.users)
    .filter((u) => u.email !== ADMIN_EMAIL)
    .map((u) => ({ name: u.name, email: u.email, isVip: !!u.isVip }));
  res.json({ users: list });
});


app.delete('/api/admin/users/:email', (req, res) => {
  if (!req.user || !req.user.isAdmin) return res.status(403).json({ error: 'Admin only' });
  const email = decodeURIComponent(String(req.params.email || '')).trim().toLowerCase();
  if (!email || email === ADMIN_EMAIL) return res.status(400).json({ error: 'Bu hesabı silmək olmaz!' });
  const db = readDb();
  if (!db.users[email]) return res.status(404).json({ error: 'İstifadəçi tapılmadı!' });
  delete db.users[email];
  Object.keys(db.sessions || {}).forEach((tok) => {
    if (db.sessions[tok] && db.sessions[tok].email === email) delete db.sessions[tok];
  });
  writeDb(db);
  res.json({ ok: true, email });
});

app.post('/api/admin/vip', (req, res) => {
  if (!req.user || !req.user.isAdmin) return res.status(403).json({ error: 'Admin only' });
  const email = String(req.body.email || '').trim().toLowerCase();
  if (!email || email === ADMIN_EMAIL) return res.status(400).json({ error: 'Düzgün e-poçt daxil edin!' });
  const db = readDb();
  if (!db.users[email]) {
    db.users[email] = {
      name: email.split('@')[0],
      email,
      googleVerified: true,
      isVip: true,
      settings: {},
      createdAt: new Date().toISOString(),
    };
  } else {
    db.users[email].isVip = !db.users[email].isVip;
  }
  writeDb(db);
  res.json({ ok: true, email, isVip: db.users[email].isVip });
});

app.get('/api/reviews', (_req, res) => {
  const db = readDb();
  res.json({ reviews: Array.isArray(db.reviews) ? db.reviews : [] });
});

app.post('/api/reviews', async (req, res) => {
  const name = String(req.body.name || 'Müştəri').trim();
  const stars = Math.min(5, Math.max(1, Number(req.body.stars || 5)));
  const text = String(req.body.text || '').trim();
  if (!text) return res.status(400).json({ error: 'Rəy mətni boş ola bilməz!' });
  const db = readDb();
  if (!Array.isArray(db.reviews)) db.reviews = [];
  const guestKey = String(req.body.guestKey || '').trim();
  const review = {
    id: Date.now(),
    name,
    stars,
    text,
    isVip: !!(req.user && req.user.isVip),
    ownerEmail: req.user ? req.user.email : 'guest',
    guestKey: req.user ? '' : guestKey,
    date: new Date().toLocaleDateString('az-AZ'),
    adminReply: '',
    replyDate: '',
  };
  db.reviews.unshift(review);
  writeDb(db);

  const mailer = getTransporter();
  if (mailer) {
    try {
      await mailer.sendMail({
        from: process.env.SMTP_USER,
        to: ADMIN_EMAIL,
        subject: `Rəqəmsal Az — Yeni Müştəri Rəyi (${stars}/5)`,
        text: `Ad: ${name}\nQiymət: ${stars}/5 ulduz\nRəy: ${text}`,
      });
    } catch {}
  }
  res.json({ ok: true, review });
});


app.post('/api/reviews/:id/reply', (req, res) => {
  if (!req.user || !req.user.isAdmin) {
    return res.status(403).json({ error: 'Yalnız Admin rəylərə cavab verə bilər' });
  }
  const id = Number(req.params.id);
  const reply = String(req.body.reply || '').trim();
  const db = readDb();
  const target = (db.reviews || []).find((r) => r.id === id);
  if (!target) return res.status(404).json({ error: 'Rəy tapılmadı' });
  target.adminReply = reply;
  target.replyDate = reply ? new Date().toLocaleDateString('az-AZ') : '';
  writeDb(db);
  res.json({ ok: true, review: target });
});

app.delete('/api/reviews/:id', (req, res) => {
  const id = Number(req.params.id);
  const db = readDb();
  const target = (db.reviews || []).find((r) => r.id === id);
  if (!target) return res.status(404).json({ error: 'Rəy tapılmadı' });
  const isOwner = req.user && target.ownerEmail && target.ownerEmail === req.user.email;
  const guestKey = String(req.headers['x-guest-key'] || '').trim();
  const isGuestOwner = !req.user && target.ownerEmail === 'guest' && target.guestKey && guestKey && target.guestKey === guestKey;
  if (!(req.user && req.user.isAdmin) && !isOwner && !isGuestOwner) {
    return res.status(403).json({ error: 'Bu rəyi silmək icazəniz yoxdur' });
  }
  db.reviews = (db.reviews || []).filter((r) => r.id !== id);
  writeDb(db);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`Rəqəmsal Az server running on port ${PORT}`));
