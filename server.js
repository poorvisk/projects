require('dotenv').config();
const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const Database = require('better-sqlite3');
const nodemailer = require('nodemailer');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// ─── Database Setup ────────────────────────────────────────────────────────────
const db = new Database(path.join(__dirname, 'luxe.db'));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name      TEXT    NOT NULL,
    email     TEXT    UNIQUE NOT NULL,
    password  TEXT    NOT NULL,
    phone     TEXT,
    created_at DATETIME DEFAULT (datetime('now','localtime'))
  );

  CREATE TABLE IF NOT EXISTS user_sessions (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER NOT NULL,
    token     TEXT    UNIQUE NOT NULL,
    created_at DATETIME DEFAULT (datetime('now','localtime')),
    FOREIGN KEY(user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS enquiries (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name      TEXT    NOT NULL,
    email     TEXT    NOT NULL,
    message   TEXT    NOT NULL,
    status    TEXT    DEFAULT 'new',       -- new | read | replied
    ip        TEXT,
    created_at DATETIME DEFAULT (datetime('now','localtime'))
  );

  CREATE TABLE IF NOT EXISTS admin_sessions (
    token      TEXT PRIMARY KEY,
    created_at DATETIME DEFAULT (datetime('now','localtime'))
  );
`);

// ─── Email Setup ──────────────────────────────────────────────────────────────
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST || 'smtp.gmail.com',
  port: process.env.SMTP_PORT || 587,
  secure: false, // true for 465, false for other ports
  auth: {
    user: process.env.SMTP_USER || 'your-email@gmail.com',
    pass: process.env.SMTP_PASS || 'your-app-password'
  }
});

// ─── Middleware ────────────────────────────────────────────────────────────────
app.use(cors({ origin: '*' }));          // tighten to your domain in production
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// Rate-limit contact form: max 5 requests per 15 min per IP
const contactLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { success: false, error: 'Too many submissions. Try again later.' }
});

// ─── Simple token auth helper ──────────────────────────────────────────────────
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'luxe@admin2026'; // change in production!

// Simple password hashing (for production, use bcrypt)
function hashPassword(password) {
  return crypto.createHash('sha256').update(password + 'luxe_salt_2026').digest('hex');
}

function requireAuth(req, res, next) {
  const token = req.headers['x-admin-token'] || req.query.token;
  if (!token) return res.status(401).json({ success: false, error: 'Unauthorized' });
  const row = db.prepare('SELECT token FROM admin_sessions WHERE token = ?').get(token);
  if (!row) return res.status(401).json({ success: false, error: 'Invalid or expired token' });
  next();
}

function requireUserAuth(req, res, next) {
  const token = req.headers['x-user-token'] || req.query.token;
  if (!token) return res.status(401).json({ success: false, error: 'Unauthorized' });
  const row = db.prepare('SELECT user_id FROM user_sessions WHERE token = ?').get(token);
  if (!row) return res.status(401).json({ success: false, error: 'Invalid or expired token' });
  req.userId = row.user_id;
  next();
}

// ─── PUBLIC ROUTES ─────────────────────────────────────────────────────────────

// POST /api/contact  — save an enquiry from the contact form
app.post('/api/contact', contactLimiter, (req, res) => {
  const { name, email, message } = req.body;

  if (!name?.trim() || !email?.trim() || !message?.trim()) {
    return res.status(400).json({ success: false, error: 'All fields are required.' });
  }

  // Basic email format check
  const emailRE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRE.test(email)) {
    return res.status(400).json({ success: false, error: 'Invalid email address.' });
  }

  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;

  db.prepare(
    'INSERT INTO enquiries (name, email, message, ip) VALUES (?, ?, ?, ?)'
  ).run(name.trim(), email.trim(), message.trim(), ip);

  res.json({ success: true, message: 'Your message has been received. We\'ll be in touch within 24 hours!' });
});

// ─── USER ROUTES ───────────────────────────────────────────────────────────────

// POST /api/user/signup  — register new user
app.post('/api/user/signup', (req, res) => {
  const { name, email, password, phone } = req.body;

  if (!name?.trim() || !email?.trim() || !password?.trim()) {
    return res.status(400).json({ success: false, error: 'Name, email, and password are required.' });
  }

  if (password.length < 6) {
    return res.status(400).json({ success: false, error: 'Password must be at least 6 characters.' });
  }

  const emailRE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRE.test(email)) {
    return res.status(400).json({ success: false, error: 'Invalid email address.' });
  }

  // Check if user already exists
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email.toLowerCase());
  if (existing) {
    return res.status(409).json({ success: false, error: 'Email already registered.' });
  }

  try {
    const hashedPassword = hashPassword(password);
    const info = db.prepare(
      'INSERT INTO users (name, email, password, phone) VALUES (?, ?, ?, ?)'
    ).run(name.trim(), email.toLowerCase().trim(), hashedPassword, phone?.trim() || null);

    // Generate token for immediate login
    const token = crypto.randomBytes(32).toString('hex');
    db.prepare('INSERT INTO user_sessions (user_id, token) VALUES (?, ?)').run(info.lastInsertRowid, token);

    res.json({ success: true, token, userId: info.lastInsertRowid, message: 'Account created successfully!' });
  } catch (error) {
    console.error('Signup error:', error);
    res.status(500).json({ success: false, error: 'Signup failed. Please try again.' });
  }
});

// POST /api/user/signin  — login existing user
app.post('/api/user/signin', (req, res) => {
  const { email, password } = req.body;

  if (!email?.trim() || !password?.trim()) {
    return res.status(400).json({ success: false, error: 'Email and password are required.' });
  }

  const user = db.prepare('SELECT id, password FROM users WHERE email = ?').get(email.toLowerCase());
  
  if (!user) {
    return res.status(401).json({ success: false, error: 'Invalid email or password.' });
  }

  const hashedPassword = hashPassword(password);
  if (user.password !== hashedPassword) {
    return res.status(401).json({ success: false, error: 'Invalid email or password.' });
  }

  // Generate token
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO user_sessions (user_id, token) VALUES (?, ?)').run(user.id, token);

  res.json({ success: true, token, userId: user.id, message: 'Login successful!' });
});

// POST /api/user/logout  — logout user
app.post('/api/user/logout', requireUserAuth, (req, res) => {
  const token = req.headers['x-user-token'];
  db.prepare('DELETE FROM user_sessions WHERE token = ?').run(token);
  res.json({ success: true });
});

// GET /api/user/profile  — get user info
app.get('/api/user/profile', requireUserAuth, (req, res) => {
  const user = db.prepare('SELECT id, name, email, phone, created_at FROM users WHERE id = ?').get(req.userId);
  if (!user) {
    return res.status(404).json({ success: false, error: 'User not found.' });
  }
  res.json({ success: true, user });
});

// ─── ADMIN ROUTES ──────────────────────────────────────────────────────────────

// POST /api/admin/login
app.post('/api/admin/login', (req, res) => {
  const { password } = req.body;
  if (password !== ADMIN_PASSWORD) {
    return res.status(401).json({ success: false, error: 'Wrong password.' });
  }

  // Generate a simple random token
  const token = Math.random().toString(36).slice(2) + Date.now().toString(36);
  db.prepare('INSERT INTO admin_sessions (token) VALUES (?)').run(token);

  res.json({ success: true, token });
});

// POST /api/admin/logout
app.post('/api/admin/logout', requireAuth, (req, res) => {
  const token = req.headers['x-admin-token'] || req.query.token;
  db.prepare('DELETE FROM admin_sessions WHERE token = ?').run(token);
  res.json({ success: true });
});

// GET /api/admin/enquiries  — list all enquiries (newest first)
app.get('/api/admin/enquiries', requireAuth, (req, res) => {
  const { status, search, page = 1 } = req.query;
  const limit = 20;
  const offset = (parseInt(page) - 1) * limit;

  let query = 'WHERE 1=1';
  const params = [];

  if (status && status !== 'all') {
    query += ' AND status = ?';
    params.push(status);
  }

  if (search) {
    query += ' AND (name LIKE ? OR email LIKE ? OR message LIKE ?)';
    const s = `%${search}%`;
    params.push(s, s, s);
  }

  const total = db.prepare(`SELECT COUNT(*) as cnt FROM enquiries ${query}`).get(...params).cnt;
  const rows  = db.prepare(`SELECT * FROM enquiries ${query} ORDER BY created_at DESC LIMIT ? OFFSET ?`).all(...params, limit, offset);

  res.json({ success: true, total, page: parseInt(page), pages: Math.ceil(total / limit), data: rows });
});

// PATCH /api/admin/enquiries/:id/status  — mark as read / replied
app.patch('/api/admin/enquiries/:id/status', requireAuth, (req, res) => {
  const { status } = req.body;
  if (!['new', 'read', 'replied'].includes(status)) {
    return res.status(400).json({ success: false, error: 'Invalid status.' });
  }
  const info = db.prepare('UPDATE enquiries SET status = ? WHERE id = ?').run(status, req.params.id);
  if (info.changes === 0) return res.status(404).json({ success: false, error: 'Not found.' });
  res.json({ success: true });
});

// POST /api/admin/enquiries/:id/reply  — send email reply and mark as replied
app.post('/api/admin/enquiries/:id/reply', requireAuth, async (req, res) => {
  const { replyMessage } = req.body;
  if (!replyMessage?.trim()) {
    return res.status(400).json({ success: false, error: 'Reply message is required.' });
  }

  const enquiry = db.prepare('SELECT * FROM enquiries WHERE id = ?').get(req.params.id);
  if (!enquiry) return res.status(404).json({ success: false, error: 'Enquiry not found.' });

  try {
    await transporter.sendMail({
      from: `"Luxe Interior" <${process.env.SMTP_USER || 'your-email@gmail.com'}>`,
      to: enquiry.email,
      subject: 'Re: Your Enquiry to Luxe Interior',
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
          <h2 style="color: #D4AF37;">Thank you for contacting Luxe Interior</h2>
          <p>Dear ${enquiry.name},</p>
          <p>We received your message:</p>
          <blockquote style="border-left: 4px solid #D4AF37; padding-left: 10px; margin: 10px 0; color: #666;">
            ${enquiry.message.replace(/\n/g, '<br>')}
          </blockquote>
          <p>Our response:</p>
          <p>${replyMessage.replace(/\n/g, '<br>')}</p>
          <p>Best regards,<br>Luxe Interior Team</p>
        </div>
      `
    });

    // Mark as replied
    db.prepare('UPDATE enquiries SET status = ? WHERE id = ?').run('replied', req.params.id);

    res.json({ success: true, message: 'Reply sent successfully.' });
  } catch (error) {
    console.error('Email error:', error);
    res.status(500).json({ success: false, error: 'Failed to send email.' });
  }
});

// DELETE /api/admin/enquiries/:id
app.delete('/api/admin/enquiries/:id', requireAuth, (req, res) => {
  const info = db.prepare('DELETE FROM enquiries WHERE id = ?').run(req.params.id);
  if (info.changes === 0) return res.status(404).json({ success: false, error: 'Not found.' });
  res.json({ success: true });
});

// GET /api/admin/stats  — dashboard summary numbers
app.get('/api/admin/stats', requireAuth, (req, res) => {
  const total   = db.prepare('SELECT COUNT(*) as n FROM enquiries').get().n;
  const newOnes = db.prepare("SELECT COUNT(*) as n FROM enquiries WHERE status='new'").get().n;
  const read    = db.prepare("SELECT COUNT(*) as n FROM enquiries WHERE status='read'").get().n;
  const replied = db.prepare("SELECT COUNT(*) as n FROM enquiries WHERE status='replied'").get().n;

  // Last 7 days trend
  const trend = db.prepare(`
    SELECT date(created_at) as day, COUNT(*) as cnt
    FROM enquiries
    WHERE created_at >= date('now','-6 days')
    GROUP BY day ORDER BY day
  `).all();

  res.json({ success: true, stats: { total, new: newOnes, read, replied }, trend });
});

// ─── Serve admin dashboard SPA ─────────────────────────────────────────────────
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin', 'index.html'));
});

// ─── 404 fallback ─────────────────────────────────────────────────────────────
app.use((req, res) => res.status(404).json({ success: false, error: 'Route not found.' }));

// ─── Start ────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n✦ Luxe Interior Backend running at http://localhost:${PORT}`);
  console.log(`  Admin dashboard: http://localhost:${PORT}/admin`);
  console.log(`  Admin password : ${ADMIN_PASSWORD}\n`);
});
