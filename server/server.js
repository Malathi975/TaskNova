// ============================================================
// server.js — TaskNova Backend
// ============================================================
// A beginner-friendly Express server that provides:
//   - User registration & login (bcrypt + JWT)
//   - Task CRUD (per-user)
//   - Profile management
//   - Password reset via simulated email / SMS OTP
//   - Serves the frontend static files
//
// Data is stored in a local JSON file (no MongoDB needed).
// ============================================================

const express    = require('express');
const cors       = require('cors');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const crypto     = require('crypto');
const path       = require('path');
const fs         = require('fs');
const nodemailer = require('nodemailer');

// ── CONFIG ──────────────────────────────────────────────────
const PORT       = 3000;
const JWT_SECRET = 'studyflow_pro_secret_key_change_in_production';
const JWT_EXPIRY = '7d';         // tokens last 7 days
const SALT_ROUNDS = 10;          // bcrypt cost factor
const OTP_EXPIRY_MS = 5 * 60 * 1000; // 5 minutes

// ── EMAIL TRANSPORTER (Nodemailer) ──────────────────────────
// We auto-create a free Ethereal test account on startup.
// Emails are REALLY sent and can be viewed in a browser via
// the preview URL returned in the API response.
//
// To switch to Gmail in production, replace with:
//   const transporter = nodemailer.createTransport({
//     service: 'gmail',
//     auth: { user: 'you@gmail.com', pass: 'your-app-password' }
//   });
//
let emailTransporter = null;
let etherealUser = null;

async function setupEmail() {
  try {
    // Create a free Ethereal test email account automatically
    const testAccount = await nodemailer.createTestAccount();
    etherealUser = testAccount.user;

    emailTransporter = nodemailer.createTransport({
      host: testAccount.smtp.host,
      port: testAccount.smtp.port,
      secure: testAccount.smtp.secure,
      auth: {
        user: testAccount.user,
        pass: testAccount.pass
      }
    });

    console.log(`   📧 Email ready (Ethereal test account: ${testAccount.user})`);
  } catch (err) {
    console.error('   ⚠️  Email setup failed:', err.message);
    console.log('   ℹ️  OTP will still be shown in API response for testing.');
  }
}

// ── JSON FILE DATABASE ──────────────────────────────────────
// We store everything in a single JSON file so there's zero
// setup — no MongoDB, no SQL, just a file on disk.

const DATA_DIR  = path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'db.json');

// Ensure the data directory exists
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

/** Read the entire database from disk */
function readDB() {
  try {
    if (!fs.existsSync(DATA_FILE)) return { users: [], tasks: {} };
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch {
    return { users: [], tasks: {} };
  }
}

/** Write the entire database to disk */
function writeDB(db) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2), 'utf8');
}

// ── EXPRESS APP ─────────────────────────────────────────────
const app = express();
app.use(cors());
app.use(express.json());

// Serve frontend static files from parent directory
app.use(express.static(path.join(__dirname, '..')));

// ── JWT AUTH MIDDLEWARE ──────────────────────────────────────
// Attach this to any route that needs a logged-in user.

function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Not authenticated. Please log in.' });
  }
  try {
    const token = header.split(' ')[1];
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded; // { username, iat, exp }
    next();
  } catch {
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

// ============================================================
// AUTH ROUTES
// ============================================================

// ── REGISTER ────────────────────────────────────────────────
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, phone, password } = req.body;

    // Validation
    if (!username || username.length < 3)
      return res.status(400).json({ error: 'Username must be at least 3 characters.' });
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return res.status(400).json({ error: 'Valid email is required.' });
    if (!password || password.length < 6)
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });

    const db = readDB();

    // Check duplicates
    if (db.users.some(u => u.username.toLowerCase() === username.toLowerCase()))
      return res.status(409).json({ error: 'Username is already taken.' });
    if (db.users.some(u => u.email.toLowerCase() === email.toLowerCase()))
      return res.status(409).json({ error: 'Email is already registered.' });

    // Hash password with bcrypt
    const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

    // Store user
    db.users.push({
      username,
      email: email.toLowerCase(),
      phone: phone || '',
      password: hashedPassword,
      createdAt: new Date().toISOString()
    });
    db.tasks[username] = [];
    writeDB(db);

    console.log(`✅ New user registered: ${username}`);
    res.status(201).json({ message: 'Account created successfully!' });

  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── LOGIN ───────────────────────────────────────────────────
app.post('/api/auth/login', async (req, res) => {
  try {
    const { identifier, password } = req.body;

    if (!identifier || !password)
      return res.status(400).json({ error: 'Username/email and password are required.' });

    const db = readDB();
    const user = db.users.find(u =>
      u.username.toLowerCase() === identifier.toLowerCase() ||
      u.email.toLowerCase() === identifier.toLowerCase()
    );

    if (!user)
      return res.status(401).json({ error: 'Invalid credentials.' });

    // Compare password with bcrypt hash
    const match = await bcrypt.compare(password, user.password);
    if (!match)
      return res.status(401).json({ error: 'Invalid credentials.' });

    // Generate JWT token
    const token = jwt.sign({ username: user.username }, JWT_SECRET, { expiresIn: JWT_EXPIRY });

    console.log(`🔓 User logged in: ${user.username}`);
    res.json({
      message: 'Login successful!',
      token,
      user: { username: user.username, email: user.email, phone: user.phone }
    });

  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── GET CURRENT USER ────────────────────────────────────────
app.get('/api/auth/me', authMiddleware, (req, res) => {
  const db = readDB();
  const user = db.users.find(u => u.username === req.user.username);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json({ username: user.username, email: user.email, phone: user.phone });
});

// ============================================================
// FORGOT / RESET PASSWORD ROUTES
// ============================================================

// In-memory OTP store (resets on server restart — fine for demo)
const otpStore = {};

// ── FORGOT PASSWORD (request OTP) ───────────────────────────
app.post('/api/auth/forgot', async (req, res) => {
  const { method, value } = req.body; // method: 'email' | 'phone', value: the address/number

  if (!method || !value)
    return res.status(400).json({ error: 'Please provide your email or phone.' });

  const db = readDB();
  let user;

  if (method === 'email') {
    user = db.users.find(u => u.email.toLowerCase() === value.toLowerCase());
  } else {
    user = db.users.find(u => u.phone === value);
  }

  if (!user)
    return res.status(404).json({ error: 'No account found with those details.' });

  // Generate 6-digit OTP
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  const expiry = Date.now() + OTP_EXPIRY_MS;

  // Store OTP in memory (keyed by username)
  otpStore[user.username] = { otp, expiry };

  console.log(`\n📨 ─────────────────────────────────────────────`);
  console.log(`   OTP for ${user.username}: ${otp}`);
  console.log(`   Method: ${method} → ${value}`);
  console.log(`   Expires: ${new Date(expiry).toLocaleTimeString()}`);
  console.log(`──────────────────────────────────────────────────\n`);

  let emailPreviewUrl = null;

  // ── SEND REAL EMAIL via Nodemailer ──
  if (method === 'email' && emailTransporter) {
    try {
      const mailResult = await emailTransporter.sendMail({
        from: `"TaskNova" <${etherealUser}>`,
        to: user.email,
        subject: '🔑 Your TaskNova Password Reset Code',
        html: `
          <div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;padding:30px;background:#f8f8ff;border-radius:12px;">
            <div style="text-align:center;margin-bottom:20px;">
              <h1 style="color:#6366f1;margin:0;">📚 TaskNova</h1>
              <p style="color:#999;font-size:14px;">Password Reset Request</p>
            </div>
            <div style="background:white;padding:24px;border-radius:8px;border:1px solid #eee;">
              <p>Hi <strong>${user.username}</strong>,</p>
              <p>You requested a password reset. Here is your 6-digit verification code:</p>
              <div style="text-align:center;margin:24px 0;">
                <span style="font-size:36px;font-weight:bold;letter-spacing:8px;color:#6366f1;background:#f0f0ff;padding:12px 24px;border-radius:8px;border:2px dashed #6366f1;">
                  ${otp}
                </span>
              </div>
              <p style="color:#e74c3c;font-size:13px;">⏰ This code expires in <strong>5 minutes</strong>.</p>
              <p style="font-size:13px;color:#666;">If you didn't request this, you can safely ignore this email.</p>
            </div>
            <p style="text-align:center;color:#aaa;font-size:12px;margin-top:20px;">© 2026 TaskNova — Student Task Manager</p>
          </div>
        `
      });

      // Get Ethereal preview URL (lets you view the email in browser)
      emailPreviewUrl = nodemailer.getTestMessageUrl(mailResult);
      console.log(`   📬 Email sent! Preview: ${emailPreviewUrl}`);
    } catch (err) {
      console.error('   ❌ Email send failed:', err.message);
    }
  }

  // ── SMS SIMULATION for phone method ──
  if (method === 'phone') {
    console.log(`   📱 SMS would be sent to ${user.phone} with OTP: ${otp}`);
    console.log(`   ℹ️  (To use real SMS, integrate Twilio here)`);
  }

  res.json({
    message: method === 'email'
      ? '📧 A recovery code has been sent to your email!'
      : '📱 A recovery code has been sent via SMS!',
    // The simulated OTP is shown for testing convenience
    simulatedOTP: otp,
    // Ethereal email preview link (open this to view the actual email)
    emailPreviewUrl: emailPreviewUrl || null,
    username: user.username
  });
});

// ── RESET PASSWORD (verify OTP + set new password) ──────────
app.post('/api/auth/reset', async (req, res) => {
  const { username, otp, newPassword } = req.body;

  if (!username || !otp || !newPassword)
    return res.status(400).json({ error: 'All fields are required.' });

  if (newPassword.length < 6)
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });

  // Check OTP
  const stored = otpStore[username];
  if (!stored)
    return res.status(400).json({ error: 'No active reset request. Please request a new code.' });

  if (Date.now() > stored.expiry) {
    delete otpStore[username];
    return res.status(400).json({ error: 'OTP has expired. Please request a new code.' });
  }

  if (stored.otp !== otp)
    return res.status(400).json({ error: 'Invalid OTP code.' });

  // Update password
  const db = readDB();
  const userIndex = db.users.findIndex(u => u.username === username);
  if (userIndex === -1) return res.status(404).json({ error: 'User not found.' });

  db.users[userIndex].password = await bcrypt.hash(newPassword, SALT_ROUNDS);
  writeDB(db);
  delete otpStore[username];

  console.log(`🔑 Password reset for: ${username}`);
  res.json({ message: 'Password updated successfully!' });
});

// ============================================================
// PROFILE ROUTES
// ============================================================

// ── GET PROFILE ─────────────────────────────────────────────
app.get('/api/profile', authMiddleware, (req, res) => {
  const db = readDB();
  const user = db.users.find(u => u.username === req.user.username);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json({ username: user.username, email: user.email, phone: user.phone });
});

// ── UPDATE PROFILE ──────────────────────────────────────────
app.put('/api/profile', authMiddleware, (req, res) => {
  const { email, phone } = req.body;

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    return res.status(400).json({ error: 'Valid email is required.' });

  const db = readDB();
  const existingEmail = db.users.find(
    u => u.email.toLowerCase() === email.toLowerCase() && u.username !== req.user.username
  );
  if (existingEmail) return res.status(409).json({ error: 'Email already used by another account.' });

  const userIndex = db.users.findIndex(u => u.username === req.user.username);
  if (userIndex === -1) return res.status(404).json({ error: 'User not found.' });

  db.users[userIndex].email = email.toLowerCase();
  db.users[userIndex].phone = phone || '';
  writeDB(db);

  res.json({ message: 'Profile updated!' });
});

// ============================================================
// TASK ROUTES
// ============================================================

// ── GET ALL TASKS for current user ──────────────────────────
app.get('/api/tasks', authMiddleware, (req, res) => {
  const db = readDB();
  const tasks = db.tasks[req.user.username] || [];
  res.json(tasks);
});

// ── ADD NEW TASK ────────────────────────────────────────────
app.post('/api/tasks', authMiddleware, (req, res) => {
  const { title, dueDate } = req.body;

  if (!title || !title.trim())
    return res.status(400).json({ error: 'Task title is required.' });

  const db = readDB();
  if (!db.tasks[req.user.username]) db.tasks[req.user.username] = [];

  const task = {
    id: crypto.randomBytes(8).toString('hex'),
    title: title.trim(),
    dueDate: dueDate || '',
    completed: false,
    createdAt: new Date().toISOString()
  };

  db.tasks[req.user.username].push(task);
  writeDB(db);

  res.status(201).json(task);
});

// ── UPDATE TASK (toggle complete) ───────────────────────────
app.put('/api/tasks/:id', authMiddleware, (req, res) => {
  const db = readDB();
  const tasks = db.tasks[req.user.username] || [];
  const task = tasks.find(t => t.id === req.params.id);

  if (!task) return res.status(404).json({ error: 'Task not found.' });

  // Update any provided fields
  if (req.body.completed !== undefined) task.completed = req.body.completed;
  if (req.body.title !== undefined) task.title = req.body.title;
  if (req.body.dueDate !== undefined) task.dueDate = req.body.dueDate;

  writeDB(db);
  res.json(task);
});

// ── DELETE TASK ─────────────────────────────────────────────
app.delete('/api/tasks/:id', authMiddleware, (req, res) => {
  const db = readDB();
  const tasks = db.tasks[req.user.username] || [];
  const index = tasks.findIndex(t => t.id === req.params.id);

  if (index === -1) return res.status(404).json({ error: 'Task not found.' });

  tasks.splice(index, 1);
  writeDB(db);

  res.json({ message: 'Task deleted.' });
});

// ============================================================
// START SERVER
// ============================================================

async function startServer() {
  // Initialize the email transporter first
  await setupEmail();

  app.listen(PORT, () => {
    console.log('');
    console.log('══════════════════════════════════════════════════');
    console.log('   📚 TaskNova Backend Server');
    console.log('══════════════════════════════════════════════════');
    console.log(`   🌐 App:  http://localhost:${PORT}`);
    console.log(`   🔌 API:  http://localhost:${PORT}/api`);
    console.log('══════════════════════════════════════════════════');
    console.log('');
  });
}

startServer();

