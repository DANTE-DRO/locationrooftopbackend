// SQLite database setup for LocationRooftop
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');

// Use persistent disk on Render if available, otherwise local file
const DATA_DIR = fs.existsSync('/data') ? '/data' : path.join(__dirname, 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new Database(path.join(DATA_DIR, 'locationrooftop.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ----- Schema -----
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  full_name TEXT,
  email TEXT,
  active INTEGER DEFAULT 1,
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS inventory (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_name TEXT NOT NULL,
  category TEXT,
  quantity REAL DEFAULT 0,
  unit TEXT,
  unit_cost REAL DEFAULT 0,
  reorder_level REAL DEFAULT 0,
  location TEXT,
  updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS procurement (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  supplier TEXT,
  item_name TEXT NOT NULL,
  quantity REAL,
  unit_cost REAL,
  total_cost REAL,
  status TEXT DEFAULT 'pending',
  requested_by TEXT,
  invoice_image TEXT,
  notes TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  category TEXT,
  description TEXT,
  amount REAL NOT NULL,
  payment_method TEXT,
  reference TEXT,
  recorded_by TEXT,
  receipt_image TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS staff (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  full_name TEXT NOT NULL,
  position TEXT,
  department TEXT,
  phone TEXT,
  email TEXT,
  hire_date TEXT,
  salary REAL,
  status TEXT DEFAULT 'active',
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS staff_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  staff_id INTEGER,
  report_type TEXT,
  description TEXT,
  severity TEXT,
  reported_by TEXT,
  created_at TEXT DEFAULT (datetime('now')),
  FOREIGN KEY (staff_id) REFERENCES staff(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS supervisor_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  shift TEXT,
  notes TEXT,
  issues TEXT,
  supervisor TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT,
  action TEXT,
  details TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS daily_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_date TEXT,
  income REAL,
  expense REAL,
  profit REAL,
  interest_rate REAL,
  interest_amount REAL,
  summary TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);
`);

// ----- Seed default users -----
function seedUsers() {
  const count = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
  if (count > 0) return;

  const adminPwd = process.env.ADMIN_INITIAL_PASSWORD || '119722';
  const defaultPwd = 'changeme123';

  const insert = db.prepare(
    'INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, ?, ?)'
  );

  const seed = [
    ['admin', adminPwd, 'admin', 'System Administrator'],
    ['director', defaultPwd, 'director', 'Director'],
    ['finance', defaultPwd, 'finance_manager', 'Finance Manager'],
    ['accounts', defaultPwd, 'accounts', 'Accounts Officer'],
    ['auditor', defaultPwd, 'auditor', 'Auditor'],
    ['cost', defaultPwd, 'cost_controller', 'Cost Controller'],
    ['procurement', defaultPwd, 'procurement', 'Procurement Officer'],
    ['store', defaultPwd, 'storekeeper', 'Store Keeper'],
    ['hr', defaultPwd, 'hr', 'HR Officer'],
    ['supervisor', defaultPwd, 'supervisor', 'Supervisor'],
  ];

  for (const [u, p, r, n] of seed) {
    insert.run(u, bcrypt.hashSync(p, 10), r, n);
  }

  // Default interest rate setting
  db.prepare('INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)').run(
    'interest_rate',
    '5'
  );
  console.log('[db] Seeded default users and settings');
}

seedUsers();

module.exports = db;
