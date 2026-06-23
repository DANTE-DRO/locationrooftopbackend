// LocationRooftop backend — Express + SQLite + JWT
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const cron = require('node-cron');
const PDFDocument = require('pdfkit');
const { v4: uuidv4 } = require('uuid');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET || 'locationrooftop-dev-secret-change-me';

// ----- Middleware -----
app.use(cors());
app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true, limit: '15mb' }));

// uploads (saved as base64 in DB to keep things simple on free tier)
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024 } });

// ----- Auth helpers -----
function sign(user) {
  return jwt.sign(
    { id: user.id, username: user.username, role: user.role, full_name: user.full_name },
    JWT_SECRET,
    { expiresIn: '12h' }
  );
}

function auth(requiredRoles = null) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'No token' });
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      req.user = payload;
      if (requiredRoles) {
        const roles = Array.isArray(requiredRoles) ? requiredRoles : [requiredRoles];
        // admin and director always have access
        if (!['admin', 'director'].includes(payload.role) && !roles.includes(payload.role)) {
          return res.status(403).json({ error: 'Forbidden' });
        }
      }
      next();
    } catch (e) {
      return res.status(401).json({ error: 'Invalid token' });
    }
  };
}

function audit(actor, action, details = '') {
  try {
    db.prepare('INSERT INTO audit_log (actor, action, details) VALUES (?, ?, ?)').run(
      actor || 'system',
      action,
      typeof details === 'string' ? details : JSON.stringify(details)
    );
  } catch (e) {}
}

// ============================================================
// AUTH ROUTES
// ============================================================
app.post('/api/login', (req, res) => {
  const { username, password, role } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Missing credentials' });

  const user = db.prepare('SELECT * FROM users WHERE username = ? AND active = 1').get(username);
  if (!user) return res.status(401).json({ error: 'Invalid username or password' });

  const ok = bcrypt.compareSync(password, user.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid username or password' });

  // optional: enforce login-as role
  if (role && role !== user.role && user.role !== 'admin' && user.role !== 'director') {
    return res.status(403).json({ error: `This account is registered as ${user.role}, not ${role}` });
  }

  audit(user.username, 'login', `Logged in as ${user.role}`);
  res.json({
    token: sign(user),
    user: { id: user.id, username: user.username, role: user.role, full_name: user.full_name },
  });
});

app.get('/api/me', auth(), (req, res) => {
  res.json({ user: req.user });
});

// Change own password
app.post('/api/change-password', auth(), (req, res) => {
  const { current_password, new_password } = req.body || {};
  if (!new_password || new_password.length < 4)
    return res.status(400).json({ error: 'Password too short' });

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  if (!bcrypt.compareSync(current_password || '', user.password_hash))
    return res.status(401).json({ error: 'Current password incorrect' });

  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(
    bcrypt.hashSync(new_password, 10),
    req.user.id
  );
  audit(req.user.username, 'change_password', 'self');
  res.json({ success: true });
});

// ============================================================
// ADMIN ROUTES — manage users, reset passwords
// ============================================================
app.get('/api/admin/users', auth('admin'), (req, res) => {
  const users = db
    .prepare('SELECT id, username, role, full_name, email, active, created_at FROM users ORDER BY id')
    .all();
  res.json(users);
});

app.post('/api/admin/users', auth('admin'), (req, res) => {
  const { username, password, role, full_name, email } = req.body || {};
  if (!username || !password || !role)
    return res.status(400).json({ error: 'Missing fields' });
  try {
    const info = db
      .prepare(
        'INSERT INTO users (username, password_hash, role, full_name, email) VALUES (?, ?, ?, ?, ?)'
      )
      .run(username, bcrypt.hashSync(password, 10), role, full_name || '', email || '');
    audit(req.user.username, 'create_user', { username, role });
    res.json({ id: info.lastInsertRowid });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

app.post('/api/admin/reset-password', auth('admin'), (req, res) => {
  const { user_id, new_password } = req.body || {};
  if (!user_id || !new_password) return res.status(400).json({ error: 'Missing fields' });
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(
    bcrypt.hashSync(new_password, 10),
    user_id
  );
  audit(req.user.username, 'reset_password', { user_id });
  res.json({ success: true });
});

app.patch('/api/admin/users/:id', auth('admin'), (req, res) => {
  const { active, role, full_name, email } = req.body || {};
  const fields = [];
  const values = [];
  if (typeof active === 'number') { fields.push('active = ?'); values.push(active); }
  if (role) { fields.push('role = ?'); values.push(role); }
  if (full_name !== undefined) { fields.push('full_name = ?'); values.push(full_name); }
  if (email !== undefined) { fields.push('email = ?'); values.push(email); }
  if (!fields.length) return res.status(400).json({ error: 'Nothing to update' });
  values.push(req.params.id);
  db.prepare(`UPDATE users SET ${fields.join(', ')} WHERE id = ?`).run(...values);
  audit(req.user.username, 'update_user', { id: req.params.id });
  res.json({ success: true });
});

app.delete('/api/admin/users/:id', auth('admin'), (req, res) => {
  db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
  audit(req.user.username, 'delete_user', { id: req.params.id });
  res.json({ success: true });
});

app.get('/api/admin/audit-log', auth('admin'), (req, res) => {
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 500').all();
  res.json(rows);
});

// ============================================================
// SETTINGS (interest rate, etc.)
// ============================================================
app.get('/api/settings', auth(), (req, res) => {
  const rows = db.prepare('SELECT key, value FROM settings').all();
  const obj = {};
  rows.forEach((r) => (obj[r.key] = r.value));
  res.json(obj);
});

app.post('/api/settings', auth(['admin', 'finance_manager']), (req, res) => {
  const stmt = db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)');
  Object.entries(req.body || {}).forEach(([k, v]) => stmt.run(k, String(v)));
  audit(req.user.username, 'update_settings', req.body);
  res.json({ success: true });
});

// ============================================================
// INVENTORY (storekeeper, cost controller view)
// ============================================================
app.get('/api/inventory', auth(), (req, res) => {
  res.json(db.prepare('SELECT * FROM inventory ORDER BY item_name').all());
});

app.post('/api/inventory', auth(['storekeeper', 'cost_controller']), (req, res) => {
  const { item_name, category, quantity, unit, unit_cost, reorder_level, location } = req.body || {};
  if (!item_name) return res.status(400).json({ error: 'item_name required' });
  const info = db
    .prepare(
      'INSERT INTO inventory (item_name, category, quantity, unit, unit_cost, reorder_level, location) VALUES (?,?,?,?,?,?,?)'
    )
    .run(item_name, category || '', quantity || 0, unit || '', unit_cost || 0, reorder_level || 0, location || '');
  audit(req.user.username, 'inventory_add', { item_name });
  res.json({ id: info.lastInsertRowid });
});

app.patch('/api/inventory/:id', auth(['storekeeper', 'cost_controller']), (req, res) => {
  const allowed = ['item_name', 'category', 'quantity', 'unit', 'unit_cost', 'reorder_level', 'location'];
  const fields = [];
  const values = [];
  allowed.forEach((k) => {
    if (req.body[k] !== undefined) { fields.push(`${k} = ?`); values.push(req.body[k]); }
  });
  if (!fields.length) return res.status(400).json({ error: 'No fields' });
  fields.push("updated_at = datetime('now')");
  values.push(req.params.id);
  db.prepare(`UPDATE inventory SET ${fields.join(', ')} WHERE id = ?`).run(...values);
  audit(req.user.username, 'inventory_update', { id: req.params.id });
  res.json({ success: true });
});

app.delete('/api/inventory/:id', auth(['storekeeper', 'admin']), (req, res) => {
  db.prepare('DELETE FROM inventory WHERE id = ?').run(req.params.id);
  audit(req.user.username, 'inventory_delete', { id: req.params.id });
  res.json({ success: true });
});

// ============================================================
// PROCUREMENT
// ============================================================
app.get('/api/procurement', auth(), (req, res) => {
  res.json(db.prepare('SELECT * FROM procurement ORDER BY id DESC').all());
});

app.post('/api/procurement', auth(['procurement', 'storekeeper']), (req, res) => {
  const { supplier, item_name, quantity, unit_cost, status, notes, invoice_image } = req.body || {};
  if (!item_name) return res.status(400).json({ error: 'item_name required' });
  const total = (parseFloat(quantity) || 0) * (parseFloat(unit_cost) || 0);
  const info = db
    .prepare(
      'INSERT INTO procurement (supplier, item_name, quantity, unit_cost, total_cost, status, requested_by, notes, invoice_image) VALUES (?,?,?,?,?,?,?,?,?)'
    )
    .run(
      supplier || '',
      item_name,
      quantity || 0,
      unit_cost || 0,
      total,
      status || 'pending',
      req.user.username,
      notes || '',
      invoice_image || null
    );
  audit(req.user.username, 'procurement_add', { item_name, total });
  res.json({ id: info.lastInsertRowid });
});

app.patch('/api/procurement/:id', auth(['procurement', 'cost_controller', 'finance_manager']), (req, res) => {
  const allowed = ['supplier', 'item_name', 'quantity', 'unit_cost', 'status', 'notes'];
  const fields = [];
  const values = [];
  allowed.forEach((k) => {
    if (req.body[k] !== undefined) { fields.push(`${k} = ?`); values.push(req.body[k]); }
  });
  if (req.body.quantity !== undefined || req.body.unit_cost !== undefined) {
    const cur = db.prepare('SELECT quantity, unit_cost FROM procurement WHERE id = ?').get(req.params.id);
    const q = req.body.quantity !== undefined ? req.body.quantity : cur.quantity;
    const u = req.body.unit_cost !== undefined ? req.body.unit_cost : cur.unit_cost;
    fields.push('total_cost = ?');
    values.push((parseFloat(q) || 0) * (parseFloat(u) || 0));
  }
  if (!fields.length) return res.status(400).json({ error: 'No fields' });
  values.push(req.params.id);
  db.prepare(`UPDATE procurement SET ${fields.join(', ')} WHERE id = ?`).run(...values);
  audit(req.user.username, 'procurement_update', { id: req.params.id });
  res.json({ success: true });
});

app.delete('/api/procurement/:id', auth(['admin', 'procurement']), (req, res) => {
  db.prepare('DELETE FROM procurement WHERE id = ?').run(req.params.id);
  audit(req.user.username, 'procurement_delete', { id: req.params.id });
  res.json({ success: true });
});

// ============================================================
// TRANSACTIONS (income/expense)
// ============================================================
app.get('/api/transactions', auth(), (req, res) => {
  const { from, to, type } = req.query;
  let sql = 'SELECT * FROM transactions WHERE 1=1';
  const args = [];
  if (from) { sql += ' AND created_at >= ?'; args.push(from); }
  if (to)   { sql += ' AND created_at <= ?'; args.push(to); }
  if (type) { sql += ' AND type = ?'; args.push(type); }
  sql += ' ORDER BY id DESC';
  res.json(db.prepare(sql).all(...args));
});

app.post('/api/transactions', auth(['accounts', 'finance_manager', 'cost_controller']), (req, res) => {
  const { type, category, description, amount, payment_method, reference, receipt_image } = req.body || {};
  if (!type || !amount) return res.status(400).json({ error: 'type and amount required' });
  const info = db
    .prepare(
      'INSERT INTO transactions (type, category, description, amount, payment_method, reference, recorded_by, receipt_image) VALUES (?,?,?,?,?,?,?,?)'
    )
    .run(type, category || '', description || '', amount, payment_method || '', reference || '', req.user.username, receipt_image || null);
  audit(req.user.username, 'transaction_add', { type, amount });
  res.json({ id: info.lastInsertRowid });
});

app.delete('/api/transactions/:id', auth(['admin', 'finance_manager']), (req, res) => {
  db.prepare('DELETE FROM transactions WHERE id = ?').run(req.params.id);
  audit(req.user.username, 'transaction_delete', { id: req.params.id });
  res.json({ success: true });
});

// ============================================================
// STAFF (HR)
// ============================================================
app.get('/api/staff', auth(), (req, res) => {
  res.json(db.prepare('SELECT * FROM staff ORDER BY full_name').all());
});

app.post('/api/staff', auth(['hr', 'admin']), (req, res) => {
  const { full_name, position, department, phone, email, hire_date, salary, status } = req.body || {};
  if (!full_name) return res.status(400).json({ error: 'full_name required' });
  const info = db
    .prepare(
      'INSERT INTO staff (full_name, position, department, phone, email, hire_date, salary, status) VALUES (?,?,?,?,?,?,?,?)'
    )
    .run(full_name, position || '', department || '', phone || '', email || '', hire_date || '', salary || 0, status || 'active');
  audit(req.user.username, 'staff_add', { full_name });
  res.json({ id: info.lastInsertRowid });
});

app.patch('/api/staff/:id', auth(['hr', 'admin']), (req, res) => {
  const allowed = ['full_name', 'position', 'department', 'phone', 'email', 'hire_date', 'salary', 'status'];
  const fields = [];
  const values = [];
  allowed.forEach((k) => {
    if (req.body[k] !== undefined) { fields.push(`${k} = ?`); values.push(req.body[k]); }
  });
  if (!fields.length) return res.status(400).json({ error: 'No fields' });
  values.push(req.params.id);
  db.prepare(`UPDATE staff SET ${fields.join(', ')} WHERE id = ?`).run(...values);
  res.json({ success: true });
});

app.delete('/api/staff/:id', auth(['hr', 'admin']), (req, res) => {
  db.prepare('DELETE FROM staff WHERE id = ?').run(req.params.id);
  res.json({ success: true });
});

// Staff behavior / code-of-conduct reports
app.get('/api/staff-reports', auth(['hr', 'admin', 'director']), (req, res) => {
  const rows = db
    .prepare(
      `SELECT sr.*, s.full_name AS staff_name FROM staff_reports sr
       LEFT JOIN staff s ON s.id = sr.staff_id ORDER BY sr.id DESC`
    )
    .all();
  res.json(rows);
});

app.post('/api/staff-reports', auth(['hr', 'supervisor']), (req, res) => {
  const { staff_id, report_type, description, severity } = req.body || {};
  if (!staff_id || !description) return res.status(400).json({ error: 'Missing fields' });
  const info = db
    .prepare(
      'INSERT INTO staff_reports (staff_id, report_type, description, severity, reported_by) VALUES (?,?,?,?,?)'
    )
    .run(staff_id, report_type || 'general', description, severity || 'low', req.user.username);
  audit(req.user.username, 'staff_report_add', { staff_id });
  res.json({ id: info.lastInsertRowid });
});

app.delete('/api/staff-reports/:id', auth(['hr', 'admin']), (req, res) => {
  db.prepare('DELETE FROM staff_reports WHERE id = ?').run(req.params.id);
  res.json({ success: true });
});

// ============================================================
// SUPERVISOR LOGS
// ============================================================
app.get('/api/supervisor-logs', auth(), (req, res) => {
  res.json(db.prepare('SELECT * FROM supervisor_logs ORDER BY id DESC').all());
});

app.post('/api/supervisor-logs', auth(['supervisor', 'admin']), (req, res) => {
  const { shift, notes, issues } = req.body || {};
  const info = db
    .prepare(
      'INSERT INTO supervisor_logs (shift, notes, issues, supervisor) VALUES (?,?,?,?)'
    )
    .run(shift || '', notes || '', issues || '', req.user.username);
  res.json({ id: info.lastInsertRowid });
});

// ============================================================
// REPORTS — daily profit/loss + interest
// ============================================================
function buildReport(fromIso, toIso) {
  const txs = db
    .prepare('SELECT type, amount FROM transactions WHERE created_at BETWEEN ? AND ?')
    .all(fromIso, toIso);
  const income = txs.filter((t) => t.type === 'income').reduce((s, t) => s + (t.amount || 0), 0);
  const expense = txs.filter((t) => t.type === 'expense').reduce((s, t) => s + (t.amount || 0), 0);
  const profit = income - expense;
  const ratesRow = db.prepare("SELECT value FROM settings WHERE key='interest_rate'").get();
  const rate = ratesRow ? parseFloat(ratesRow.value) || 0 : 0;
  const interest_amount = profit > 0 ? (profit * rate) / 100 : 0;
  return { income, expense, profit, interest_rate: rate, interest_amount };
}

app.get('/api/reports/summary', auth(), (req, res) => {
  const { from, to } = req.query;
  const fromIso = from || new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const toIso = to || new Date().toISOString();
  res.json({ from: fromIso, to: toIso, ...buildReport(fromIso, toIso) });
});

app.get('/api/reports/daily-history', auth(), (req, res) => {
  res.json(db.prepare('SELECT * FROM daily_reports ORDER BY id DESC LIMIT 60').all());
});

// PDF receipt-style report
app.get('/api/reports/pdf', auth(), (req, res) => {
  const { from, to } = req.query;
  const fromIso = from || new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const toIso = to || new Date().toISOString();
  const r = buildReport(fromIso, toIso);

  const doc = new PDFDocument({ size: [260, 700], margin: 12 });
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="locationrooftop-report-${Date.now()}.pdf"`);
  doc.pipe(res);

  // Header
  doc.fillColor('#b8860b').font('Helvetica-Bold').fontSize(16).text('LOCATIONROOFTOP', { align: 'center' });
  doc.fontSize(9).fillColor('#444').text('Management System', { align: 'center' });
  doc.moveDown(0.3);
  doc.fillColor('#000').fontSize(9).text('Daily Profit / Loss Receipt', { align: 'center' });
  doc.text('---------------------------------', { align: 'center' });

  doc.fontSize(8).fillColor('#222');
  doc.text(`From : ${new Date(fromIso).toLocaleString()}`);
  doc.text(`To   : ${new Date(toIso).toLocaleString()}`);
  doc.text(`User : ${req.user.username}`);
  doc.moveDown(0.5);
  doc.text('---------------------------------', { align: 'center' });

  doc.fontSize(10).fillColor('#006400').text(`Income         : ${r.income.toFixed(2)}`);
  doc.fillColor('#8b0000').text(`Expense        : ${r.expense.toFixed(2)}`);
  doc.fillColor(r.profit >= 0 ? '#006400' : '#8b0000').text(`Profit / Loss  : ${r.profit.toFixed(2)}`);
  doc.fillColor('#b8860b').text(`Interest ${r.interest_rate}% : ${r.interest_amount.toFixed(2)}`);
  doc.moveDown(0.5);
  doc.fillColor('#000').fontSize(8).text('---------------------------------', { align: 'center' });
  doc.text('Thank you — LocationRooftop', { align: 'center' });
  doc.text(new Date().toLocaleString(), { align: 'center' });
  doc.end();
});

// ============================================================
// CHATBOT — simple rule-based assistant (no API key needed)
// ============================================================
app.post('/api/chatbot', auth(), (req, res) => {
  const q = (req.body.message || '').toLowerCase().trim();
  let answer = "I'm your LocationRooftop assistant. Ask me about inventory, sales, profit, staff, reports or how to use a panel.";

  const totals = buildReport(new Date(Date.now() - 24 * 3600 * 1000).toISOString(), new Date().toISOString());
  const stock = db.prepare('SELECT COUNT(*) AS c, SUM(quantity*unit_cost) AS v FROM inventory').get();
  const lowstock = db.prepare('SELECT item_name, quantity, reorder_level FROM inventory WHERE quantity <= reorder_level').all();
  const staffCount = db.prepare("SELECT COUNT(*) AS c FROM staff WHERE status='active'").get().c;

  if (/hello|hi|hey|habari|jambo/.test(q)) answer = `Hi ${req.user.username}! How can I help you today?`;
  else if (/profit|loss|today|earn/.test(q)) answer = `In the last 24h — Income: ${totals.income.toFixed(2)}, Expense: ${totals.expense.toFixed(2)}, Profit: ${totals.profit.toFixed(2)}.`;
  else if (/interest/.test(q)) answer = `Current interest rate is ${totals.interest_rate}%. Estimated interest on today's profit: ${totals.interest_amount.toFixed(2)}.`;
  else if (/stock|inventory/.test(q)) answer = `You have ${stock.c} inventory items with total value ${(stock.v || 0).toFixed(2)}.`;
  else if (/low|reorder/.test(q)) answer = lowstock.length ? `Low stock items: ${lowstock.map(i => i.item_name).join(', ')}.` : 'No items are below reorder level.';
  else if (/staff|employee/.test(q)) answer = `There are ${staffCount} active staff members.`;
  else if (/help|how/.test(q)) answer = 'Use the sidebar to switch panels. Cost controller manages costs, Procurement places orders, Storekeeper tracks stock, Accounts records transactions, Finance Manager approves, HR manages staff, Supervisors log shifts. Admin manages users.';
  else if (/password|reset/.test(q)) answer = 'You can change your own password in the Profile menu. Only the Admin panel can reset other users\u2019 passwords.';
  else if (/report|pdf|receipt/.test(q)) answer = 'Open the Accounts or Finance panel and click "Download Receipt PDF" to print a daily profit/loss receipt.';
  else if (/scan|ocr|picture/.test(q)) answer = 'In any data form, click the camera icon to scan a receipt/invoice. The system uses OCR (Tesseract) right in the browser to extract amounts and supplier names automatically.';

  res.json({ answer });
});

// ============================================================
// CRON — auto generate daily report every 12 hours
// ============================================================
cron.schedule('0 */12 * * *', () => {
  try {
    const to = new Date();
    const from = new Date(Date.now() - 12 * 3600 * 1000);
    const r = buildReport(from.toISOString(), to.toISOString());
    db.prepare(
      'INSERT INTO daily_reports (report_date, income, expense, profit, interest_rate, interest_amount, summary) VALUES (?,?,?,?,?,?,?)'
    ).run(
      to.toISOString(),
      r.income,
      r.expense,
      r.profit,
      r.interest_rate,
      r.interest_amount,
      `Auto-generated 12h report. Income ${r.income}, Expense ${r.expense}, Profit ${r.profit}.`
    );
    audit('system', 'auto_report', r);
    console.log('[cron] Saved 12h auto report');
  } catch (e) {
    console.error('[cron] error', e);
  }
});

// ============================================================
// Health + static
// ============================================================
app.get('/api/health', (req, res) => res.json({ ok: true, time: new Date().toISOString() }));

// Optionally serve the frontend if placed inside ./public
const publicDir = path.join(__dirname, 'public');
if (fs.existsSync(publicDir)) {
  app.use(express.static(publicDir));
  app.get('*', (req, res) => res.sendFile(path.join(publicDir, 'index.html')));
}

app.listen(PORT, () => console.log(`LocationRooftop backend running on port ${PORT}`));
