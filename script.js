// ============================================================
// script.js — TaskNova (Frontend with Backend API)
// ============================================================
// This file now communicates with the Express backend via
// fetch() API calls. JWT token is stored in localStorage for
// session persistence. All data lives on the server.
// ============================================================

const API_BASE = '/api'; // Backend API base URL

// ── THEME MANAGEMENT ────────────────────────────────────────

function initTheme() {
  const saved = localStorage.getItem('stm_theme') || 'light';
  document.documentElement.setAttribute('data-theme', saved);
  updateThemeIcon(saved);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  const next = current === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('stm_theme', next);
  updateThemeIcon(next);
}

function updateThemeIcon(theme) {
  const btn = document.getElementById('themeToggleBtn');
  if (btn) btn.textContent = theme === 'dark' ? '☀️' : '🌙';
}
initTheme();

// ── TOKEN / AUTH HELPERS ────────────────────────────────────

/** Save JWT token after login */
function saveToken(token) {
  localStorage.setItem('stm_token', token);
}

/** Get stored JWT token */
function getToken() {
  return localStorage.getItem('stm_token');
}

/** Remove token and redirect to login */
function logout() {
  localStorage.removeItem('stm_token');
  window.location.href = 'index.html';
}

/** Check if user has a valid token, redirect to login if not */
function requireLogin() {
  if (!getToken()) {
    window.location.href = 'index.html';
    return false;
  }
  return true;
}

/** If already logged in, skip to dashboard */
function redirectIfLoggedIn() {
  if (getToken()) window.location.href = 'dashboard.html';
}

// ── API FETCH HELPER ────────────────────────────────────────
// Wraps fetch() with automatic JSON parsing, JWT header
// injection, and error handling.

async function apiFetch(endpoint, options = {}) {
  const url = API_BASE + endpoint;
  const headers = { 'Content-Type': 'application/json', ...options.headers };

  // Attach JWT token if available
  const token = getToken();
  if (token) headers['Authorization'] = 'Bearer ' + token;

  try {
    const response = await fetch(url, { ...options, headers });
    const data = await response.json();

    if (!response.ok) {
      // If 401, token is expired — log out
      if (response.status === 401 && getToken()) {
        logout();
        return null;
      }
      throw new Error(data.error || 'Something went wrong.');
    }
    return data;
  } catch (err) {
    throw err;
  }
}

// ── UI HELPERS ──────────────────────────────────────────────

let toastTimer = null;
function showToast(message, type = 'info', duration = 3000) {
  const toast = document.getElementById('toast');
  if (!toast) return;
  if (toastTimer) clearTimeout(toastTimer);
  const icons = { success: '✅', error: '❌', info: 'ℹ️' };
  toast.innerHTML = `<span>${icons[type] || ''}</span><span>${message}</span>`;
  toast.className = `show toast-${type}`;
  toastTimer = setTimeout(() => toast.classList.remove('show'), duration);
}

function showFieldError(fieldId, message) {
  const field = document.getElementById(fieldId);
  const errEl = document.getElementById(fieldId + 'Error');
  if (field) field.classList.add('error');
  if (errEl) { errEl.textContent = '⚠ ' + message; errEl.classList.add('visible'); }
}

function clearFieldError(fieldId) {
  const field = document.getElementById(fieldId);
  const errEl = document.getElementById(fieldId + 'Error');
  if (field) field.classList.remove('error');
  if (errEl) errEl.classList.remove('visible');
}

function clearAllErrors() {
  document.querySelectorAll('.error').forEach(el => el.classList.remove('error'));
  document.querySelectorAll('.field-error').forEach(el => el.classList.remove('visible'));
  const alertBox = document.getElementById('alertBox');
  if (alertBox) alertBox.style.display = 'none';
}

function showAlert(message, type = 'error') {
  const alertBox = document.getElementById('alertBox');
  if (!alertBox) return;
  alertBox.className = `alert alert-${type}`;
  alertBox.innerHTML = (type === 'error' ? '🚫 ' : '✅ ') + message;
  alertBox.style.display = 'block';
}

function checkPasswordStrength(password) {
  let score = 0;
  if (password.length >= 6) score++;
  if (password.length >= 10) score++;
  if (/[A-Z]/.test(password)) score++;
  if (/[0-9]/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;

  const fill = document.getElementById('strengthFill');
  const label = document.getElementById('strengthText');
  if (!fill || !label) return score;

  const levels = [
    { pct: '0%', color: 'transparent', text: '', clr: '' },
    { pct: '25%', color: '#ef4444', text: 'Weak', clr: '#ef4444' },
    { pct: '50%', color: '#f59e0b', text: 'Fair', clr: '#f59e0b' },
    { pct: '75%', color: '#6366f1', text: 'Good', clr: '#6366f1' },
    { pct: '100%', color: '#10b981', text: 'Strong', clr: '#10b981' },
    { pct: '100%', color: '#10b981', text: 'Very Strong', clr: '#10b981' },
  ];
  const lvl = levels[Math.min(score, 5)];
  fill.style.width = lvl.pct;
  fill.style.background = lvl.color;
  label.textContent = lvl.text;
  label.style.color = lvl.clr;
  return score;
}

function togglePassword(inputId, btnId) {
  const input = document.getElementById(inputId);
  const btn = document.getElementById(btnId);
  if (!input || !btn) return;
  input.type = input.type === 'password' ? 'text' : 'password';
  btn.textContent = input.type === 'password' ? '👁️' : '🙈';
}

function escapeHTML(str) {
  const div = document.createElement('div');
  div.appendChild(document.createTextNode(str));
  return div.innerHTML;
}

// ── REGISTER ────────────────────────────────────────────────

async function handleRegister(e) {
  e.preventDefault();
  clearAllErrors();

  const username = document.getElementById('regUsername').value.trim();
  const email    = document.getElementById('regEmail').value.trim();
  const phone    = document.getElementById('regPhone').value.trim();
  const password = document.getElementById('regPassword').value;
  const confirm  = document.getElementById('regConfirm').value;

  let valid = true;
  if (!username || username.length < 3) { showFieldError('regUsername', 'Min 3 chars required.'); valid = false; }
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { showFieldError('regEmail', 'Valid email required.'); valid = false; }
  if (password.length < 6) { showFieldError('regPassword', 'Min 6 chars required.'); valid = false; }
  if (password !== confirm) { showFieldError('regConfirm', 'Passwords do not match.'); valid = false; }

  if (!valid) {
    document.querySelector('.auth-card').classList.add('shake');
    setTimeout(() => document.querySelector('.auth-card').classList.remove('shake'), 400);
    return;
  }

  try {
    // POST to backend
    await apiFetch('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ username, email, phone, password })
    });
    showAlert('Account created! Redirecting to login…', 'success');
    setTimeout(() => window.location.href = 'index.html?registered=' + encodeURIComponent(username), 1500);
  } catch (err) {
    showAlert(err.message);
  }
}

// ── LOGIN ───────────────────────────────────────────────────

async function handleLogin(e) {
  e.preventDefault();
  clearAllErrors();

  const identifier = document.getElementById('loginUsername').value.trim();
  const password   = document.getElementById('loginPassword').value;

  if (!identifier) return showFieldError('loginUsername', 'Username or email is required.');
  if (!password)   return showFieldError('loginPassword', 'Password is required.');

  try {
    const data = await apiFetch('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ identifier, password })
    });
    if (!data) return;

    // Save JWT token and redirect
    saveToken(data.token);
    window.location.href = 'dashboard.html';
  } catch (err) {
    showAlert(err.message);
    document.getElementById('loginPassword').value = '';
  }
}

function prefillFromURL() {
  const params = new URLSearchParams(window.location.search);
  const name = params.get('registered');
  if (name) {
    const input = document.getElementById('loginUsername');
    if (input) input.value = decodeURIComponent(name);
    showAlert('Account created! You can now log in.', 'success');
  }
}

// ── PROFILE ─────────────────────────────────────────────────

async function initProfile() {
  if (!requireLogin()) return;

  try {
    const user = await apiFetch('/profile');
    if (!user) return;

    document.getElementById('profAvatar').textContent = user.username.charAt(0).toUpperCase();
    document.getElementById('profUsername').value = user.username;
    document.getElementById('profEmail').value = user.email || '';
    document.getElementById('profPhone').value = user.phone || '';
  } catch (err) {
    showToast('Failed to load profile.', 'error');
  }

  document.getElementById('profileForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAllErrors();

    const email = document.getElementById('profEmail').value.trim();
    const phone = document.getElementById('profPhone').value.trim();

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return showFieldError('profEmail', 'Valid email required.');
    }

    try {
      await apiFetch('/profile', {
        method: 'PUT',
        body: JSON.stringify({ email, phone })
      });
      showToast('Profile updated!', 'success');
    } catch (err) {
      showAlert(err.message);
    }
  });
}

// ── FORGOT PASSWORD ─────────────────────────────────────────

function initForgot() {
  const form       = document.getElementById('forgotForm');
  const emailGroup = document.getElementById('emailGroup');
  const phoneGroup = document.getElementById('phoneGroup');
  const tabEmail   = document.getElementById('tabEmail');
  const tabPhone   = document.getElementById('tabPhone');
  let currentMethod = 'email';

  tabEmail.addEventListener('click', () => {
    tabEmail.classList.add('active'); tabPhone.classList.remove('active');
    emailGroup.style.display = 'block'; phoneGroup.style.display = 'none';
    currentMethod = 'email'; clearAllErrors();
  });

  tabPhone.addEventListener('click', () => {
    tabPhone.classList.add('active'); tabEmail.classList.remove('active');
    phoneGroup.style.display = 'block'; emailGroup.style.display = 'none';
    currentMethod = 'phone'; clearAllErrors();
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAllErrors();

    const email = document.getElementById('forgotEmail').value.trim();
    const phone = document.getElementById('forgotPhone').value.trim();
    const value = currentMethod === 'email' ? email : phone;

    if (!value) {
      return showFieldError(currentMethod === 'email' ? 'forgotEmail' : 'forgotPhone',
        `${currentMethod === 'email' ? 'Email' : 'Phone'} required.`);
    }

    try {
      const data = await apiFetch('/auth/forgot', {
        method: 'POST',
        body: JSON.stringify({ method: currentMethod, value })
      });

      // Store username for the reset page
      localStorage.setItem('stm_reset_username', data.username);

      // Show success message with OTP and email preview link
      let msg = `${data.message} Your code: <strong>${data.simulatedOTP}</strong>`;
      if (data.emailPreviewUrl) {
        msg += `<br><br>📬 <a href="${data.emailPreviewUrl}" target="_blank" style="color:#6366f1;font-weight:600;">Click here to view the email →</a>`;
      }
      showAlert(msg, 'success');

      setTimeout(() => window.location.href = 'reset.html', 5000);
    } catch (err) {
      showAlert(err.message);
    }
  });
}

// ── RESET PASSWORD ──────────────────────────────────────────

function initReset() {
  document.getElementById('resetForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAllErrors();

    const username    = localStorage.getItem('stm_reset_username');
    const otp         = document.getElementById('resetToken').value.trim();
    const newPassword = document.getElementById('resetPassword').value;

    if (!username) return showAlert('No active reset session. Please go back and request a new code.');
    if (!otp) return showFieldError('resetToken', 'Enter the 6-digit code.');
    if (newPassword.length < 6) return showFieldError('resetPassword', 'Min 6 characters.');

    try {
      await apiFetch('/auth/reset', {
        method: 'POST',
        body: JSON.stringify({ username, otp, newPassword })
      });

      localStorage.removeItem('stm_reset_username');
      showAlert('Password updated! Redirecting to login…', 'success');
      setTimeout(() => window.location.href = 'index.html', 2000);
    } catch (err) {
      showAlert(err.message);
    }
  });
}

// ── DASHBOARD ───────────────────────────────────────────────

let currentFilter = 'all';
let cachedTasks = [];

async function initDashboard() {
  if (!requireLogin()) return;

  // Load user info
  try {
    const user = await apiFetch('/auth/me');
    if (!user) return;
    const nameEl = document.getElementById('currentUsername');
    const avatarEl = document.getElementById('userAvatar');
    if (nameEl) nameEl.textContent = user.username;
    if (avatarEl) avatarEl.textContent = user.username.charAt(0).toUpperCase();
  } catch {
    logout();
    return;
  }

  // Setup notification bell
  const notifBtn = document.getElementById('notifBellBtn');
  const notifDropdown = document.getElementById('notifDropdown');
  if (notifBtn && notifDropdown) {
    notifBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      notifDropdown.classList.toggle('show');
    });
    document.addEventListener('click', (e) => {
      if (!notifDropdown.contains(e.target)) notifDropdown.classList.remove('show');
    });
  }

  const clearNotifs = document.getElementById('clearNotifsBtn');
  if (clearNotifs) clearNotifs.addEventListener('click', () => {
    document.getElementById('notifList').innerHTML =
      `<div style="padding:1rem; text-align:center; color:var(--clr-muted); font-size:0.8rem;">All clear 👍</div>`;
    document.getElementById('notifBadge').style.display = 'none';
  });

  // Load tasks from backend
  await loadAndRenderTasks();
}

async function loadAndRenderTasks() {
  try {
    cachedTasks = await apiFetch('/tasks') || [];
    renderTasks();
  } catch {
    showToast('Failed to load tasks.', 'error');
  }
}

async function handleAddTask(e) {
  e.preventDefault();
  const titleInput = document.getElementById('taskTitle');
  const dateInput  = document.getElementById('taskDueDate');
  const title   = titleInput ? titleInput.value.trim() : '';
  const dueDate = dateInput  ? dateInput.value : '';

  if (!title) return showToast('Please enter a task title!', 'error');

  try {
    await apiFetch('/tasks', {
      method: 'POST',
      body: JSON.stringify({ title, dueDate })
    });
    if (titleInput) titleInput.value = '';
    if (dateInput)  dateInput.value  = '';
    await loadAndRenderTasks();
    showToast('Task added!', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function toggleTask(taskId) {
  const task = cachedTasks.find(t => t.id === taskId);
  if (!task) return;

  try {
    await apiFetch('/tasks/' + taskId, {
      method: 'PUT',
      body: JSON.stringify({ completed: !task.completed })
    });
    await loadAndRenderTasks();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function deleteTask(taskId) {
  if (!confirm('Are you sure you want to delete this task?')) return;

  try {
    await apiFetch('/tasks/' + taskId, { method: 'DELETE' });
    await loadAndRenderTasks();
    showToast('Task deleted.', 'error');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function setFilter(filter) {
  currentFilter = filter;
  document.querySelectorAll('.task-list-section .filter-tab').forEach(tab => {
    tab.classList.toggle('active', tab.dataset.filter === filter);
  });
  renderTasks();
}

function renderTasks() {
  const container = document.getElementById('taskListBody');
  if (!container) return;

  updateNotifications(cachedTasks);

  let tasks = [...cachedTasks];
  if (currentFilter === 'pending')   tasks = tasks.filter(t => !t.completed);
  if (currentFilter === 'completed') tasks = tasks.filter(t =>  t.completed);

  // Stats
  const total     = cachedTasks.length;
  const completed = cachedTasks.filter(t => t.completed).length;
  document.getElementById('statTotal').textContent     = total;
  document.getElementById('statCompleted').textContent = completed;
  document.getElementById('statPending').textContent   = total - completed;

  if (tasks.length === 0) {
    container.innerHTML = `<div class="task-empty"><div class="empty-icon">📭</div><p>No tasks found.</p></div>`;
    return;
  }

  container.innerHTML = [...tasks].reverse().map(buildTaskHTML).join('');
}

function buildTaskHTML(task) {
  const today = new Date().toISOString().slice(0, 10);
  const isOverdue = task.dueDate && task.dueDate < today && !task.completed;
  const isToday   = task.dueDate === today && !task.completed;

  let dateDisplay = '';
  if (task.dueDate) {
    const d = new Date(task.dueDate + 'T00:00:00');
    dateDisplay = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  }

  let dateIcon = '📅';
  let dateClass = '';
  if (isOverdue) { dateIcon = '⚠️'; dateDisplay += ' (Overdue)'; dateClass = 'overdue'; }
  else if (isToday) { dateIcon = '🔥'; dateDisplay += ' (Today)'; }

  return `
    <div class="task-item ${task.completed ? 'completed' : ''}" id="task-${task.id}">
      <input type="checkbox" class="task-check" ${task.completed ? 'checked' : ''}
             onchange="toggleTask('${task.id}')" />
      <div class="task-info">
        <div class="task-title-text" style="${isOverdue ? 'color:var(--clr-danger);font-weight:600;' : ''}">
          ${escapeHTML(task.title)}
        </div>
        <div class="task-meta">
          ${task.dueDate ? `<span class="task-date ${dateClass}">${dateIcon} ${dateDisplay}</span>` : ''}
          <span class="task-badge ${!task.completed ? 'pending' : ''}">${task.completed ? 'Completed' : 'Pending'}</span>
        </div>
      </div>
      <div class="task-actions">
        <button class="btn btn-sm btn-danger" onclick="deleteTask('${task.id}')">🗑️</button>
      </div>
    </div>`;
}

function updateNotifications(tasks) {
  const today = new Date().toISOString().slice(0, 10);
  const notifList = document.getElementById('notifList');
  const badge = document.getElementById('notifBadge');
  if (!notifList || !badge) return;

  const alerts = [];
  tasks.forEach(t => {
    if (t.completed) return;
    if (t.dueDate === today) alerts.push({ type: 'today', msg: `<b>${escapeHTML(t.title)}</b> is due today!` });
    else if (t.dueDate && t.dueDate < today) alerts.push({ type: 'overdue', msg: `<b>${escapeHTML(t.title)}</b> is overdue!` });
  });

  if (alerts.length > 0) {
    badge.textContent = alerts.length;
    badge.style.display = 'block';
    notifList.innerHTML = alerts.map(a =>
      `<div class="notif-item ${a.type}">${a.type === 'overdue' ? '⚠️' : '🔥'} ${a.msg}</div>`
    ).join('');
  } else {
    badge.style.display = 'none';
    notifList.innerHTML = `<div style="padding:1rem;text-align:center;color:var(--clr-muted);font-size:0.8rem;">All caught up! 👍</div>`;
  }
}

// ── PAGE ROUTER ─────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
  const page = document.body.dataset.page;

  if (page === 'login') {
    redirectIfLoggedIn();
    const form = document.getElementById('loginForm');
    if (form) { form.reset(); form.addEventListener('submit', handleLogin); }
    prefillFromURL();
    const t = document.getElementById('pwdToggleLogin');
    if (t) t.addEventListener('click', () => togglePassword('loginPassword', 'pwdToggleLogin'));
    ['loginUsername', 'loginPassword'].forEach(id => {
      const el = document.getElementById(id); if (el) el.addEventListener('input', () => clearFieldError(id));
    });
  }
  else if (page === 'register') {
    redirectIfLoggedIn();
    const form = document.getElementById('registerForm');
    if (form) form.addEventListener('submit', handleRegister);
    const pwdInput = document.getElementById('regPassword');
    if (pwdInput) pwdInput.addEventListener('input', () => { checkPasswordStrength(pwdInput.value); clearFieldError('regPassword'); });
    ['pwdToggleReg', 'pwdToggleConfirm'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.addEventListener('click', () => togglePassword(id === 'pwdToggleReg' ? 'regPassword' : 'regConfirm', id));
    });
    ['regUsername', 'regEmail', 'regPhone', 'regPassword', 'regConfirm'].forEach(id => {
      const el = document.getElementById(id); if (el) el.addEventListener('input', () => clearFieldError(id));
    });
  }
  else if (page === 'dashboard') {
    initDashboard();
    const form = document.getElementById('addTaskForm');
    if (form) form.addEventListener('submit', handleAddTask);
    document.querySelectorAll('.task-list-section .filter-tab').forEach(tab => {
      tab.addEventListener('click', () => setFilter(tab.dataset.filter));
    });
  }
  else if (page === 'profile') {
    initProfile();
    ['profEmail', 'profPhone'].forEach(id => {
      const el = document.getElementById(id); if (el) el.addEventListener('input', () => clearFieldError(id));
    });
  }
  else if (page === 'forgot') {
    initForgot();
    ['forgotEmail', 'forgotPhone'].forEach(id => {
      const el = document.getElementById(id); if (el) el.addEventListener('input', () => clearFieldError(id));
    });
  }
  else if (page === 'reset') {
    initReset();
    const t = document.getElementById('pwdToggleReset');
    if (t) t.addEventListener('click', () => togglePassword('resetPassword', 'pwdToggleReset'));
    ['resetToken', 'resetPassword'].forEach(id => {
      const el = document.getElementById(id); if (el) el.addEventListener('input', () => clearFieldError(id));
    });
  }

  // Theme toggle (all pages)
  const themeBtn = document.getElementById('themeToggleBtn');
  if (themeBtn) themeBtn.addEventListener('click', toggleTheme);

  // Initialize particles
  initParticles();
});

// ── FLOATING PARTICLES SYSTEM ───────────────────────────────

function initParticles() {
  const canvas = document.createElement('canvas');
  canvas.id = 'particleCanvas';
  document.body.appendChild(canvas);
  
  const ctx = canvas.getContext('2d');
  let width, height;
  let particles = [];
  
  function resize() {
    width = canvas.width = window.innerWidth;
    height = canvas.height = window.innerHeight;
  }
  
  window.addEventListener('resize', resize);
  resize();
  
  class Particle {
    constructor() {
      this.x = Math.random() * width;
      this.y = Math.random() * height;
      this.vx = (Math.random() - 0.5) * 0.8;
      this.vy = (Math.random() - 0.5) * 0.8;
      this.radius = Math.random() * 2 + 1;
    }
    
    update() {
      this.x += this.vx;
      this.y += this.vy;
      
      if (this.x < 0 || this.x > width) this.vx = -this.vx;
      if (this.y < 0 || this.y > height) this.vy = -this.vy;
    }
    
    draw() {
      // Pick a color based on current theme
      const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
      ctx.fillStyle = isDark ? 'rgba(99, 102, 241, 0.4)' : 'rgba(99, 102, 241, 0.2)';
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
      ctx.fill();
    }
  }
  
  // Decide particle count depending on screen size
  const particleCount = window.innerWidth < 768 ? 30 : 60;
  for (let i = 0; i < particleCount; i++) {
    particles.push(new Particle());
  }
  
  function animate() {
    ctx.clearRect(0, 0, width, height);
    
    particles.forEach(p => {
      p.update();
      p.draw();
    });
    
    // Draw lines between close particles
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        
        if (dist < 120) {
          const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
          const opacity = 1 - dist / 120;
          ctx.strokeStyle = isDark 
            ? `rgba(99, 102, 241, ${opacity * 0.2})` 
            : `rgba(99, 102, 241, ${opacity * 0.1})`;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.stroke();
        }
      }
    }
    
    requestAnimationFrame(animate);
  }
  
  animate();
}
