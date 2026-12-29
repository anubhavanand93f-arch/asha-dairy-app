const express = require('express');
const path = require('path');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const JWT_SECRET = process.env.JWT_SECRET || 'asha-dairy-secret-change-in-railway';

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes('localhost')
    ? { rejectUnauthorized: false }
    : false
});

async function initDB() {
  if (!process.env.DATABASE_URL) {
    console.warn('DATABASE_URL set nahi hai; DB tables skip kiye gaye.');
    return;
  }

  // Users table (owner, admin, farmer)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(60) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role VARCHAR(20) NOT NULL CHECK (role IN ('owner', 'admin', 'farmer')),
      name VARCHAR(150) NOT NULL,
      farmer_code VARCHAR(50),
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  // Milk rate settings (single row id=1)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS settings (
      id INT PRIMARY KEY,
      milk_rate NUMERIC(10,2) NOT NULL DEFAULT 50.00
    );
  `);
  await pool.query(`
    INSERT INTO settings (id, milk_rate) VALUES (1, 50.00)
    ON CONFLICT (id) DO NOTHING;
  `);

  // Products table (milk, cattlefeed, dairy products)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS products (
      id SERIAL PRIMARY KEY,
      name VARCHAR(150) NOT NULL,
      category VARCHAR(50) NOT NULL,
      rate NUMERIC(10,2) NOT NULL,
      unit VARCHAR(30) DEFAULT 'unit',
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  // Milk collection records
  await pool.query(`
    CREATE TABLE IF NOT EXISTS milk_records (
      id SERIAL PRIMARY KEY,
      farmer_code VARCHAR(50) NOT NULL,
      farmer_name VARCHAR(150) NOT NULL,
      qty NUMERIC(10,2) NOT NULL,
      rate NUMERIC(10,2) NOT NULL,
      amount NUMERIC(10,2) NOT NULL,
      entry_date DATE NOT NULL,
      shift VARCHAR(20) NOT NULL,
      added_by VARCHAR(60),
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  // Default Owner account (username: owner, password: owner123)
  const ownerCheck = await pool.query(`SELECT id FROM users WHERE role = 'owner' LIMIT 1`);
  if (ownerCheck.rows.length === 0) {
    const hash = await bcrypt.hash('owner123', 10);
    await pool.query(
      `INSERT INTO users (username, password_hash, role, name) VALUES ($1, $2, 'owner', $3)`,
      ['owner', hash, 'ASHA Dairy Owner']
    );
    console.log('Default Owner created -> username: owner | password: owner123');
  }
}

// Auth Middleware
function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Login required' });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function allowRoles(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Access denied' });
    }
    next();
  };
}

// --- LOGIN ---
app.post('/api/login', async (req, res) => {
  try {
    const username = (req.body.username || '').trim().toLowerCase();
    const password = req.body.password || '';
    const result = await pool.query(`SELECT * FROM users WHERE LOWER(username) = $1`, [username]);
    const user = result.rows[0];
    if (!user) return res.status(401).json({ error: 'Invalid username or password' });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid username or password' });

    const payload = {
      id: user.id,
      username: user.username,
      role: user.role,
      name: user.name,
      farmer_code: user.farmer_code
    };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: payload });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Login error' });
  }
});

// --- CURRENT USER ---
app.get('/api/me', auth, (req, res) => res.json({ user: req.user }));

// --- OWNER: Appoint new Admin ---
app.post('/api/admins', auth, allowRoles('owner'), async (req, res) => {
  try {
    const username = (req.body.username || '').trim().toLowerCase();
    const name = (req.body.name || '').trim();
    const password = req.body.password || '';
    if (!username || !name || !password) {
      return res.status(400).json({ error: 'Sabhi fields zaroori hain' });
    }
    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      `INSERT INTO users (username, password_hash, role, name)
       VALUES ($1, $2, 'admin', $3)
       RETURNING id, username, role, name`,
      [username, hash, name]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Yeh username pehle se maujood hai' });
    res.status(500).json({ error: 'Admin add nahi ho saka' });
  }
});

app.get('/api/admins', auth, allowRoles('owner'), async (req, res) => {
  const result = await pool.query(
    `SELECT id, username, name, created_at FROM users WHERE role = 'admin' ORDER BY id DESC`
  );
  res.json(result.rows);
});

// --- OWNER & ADMIN: Add / View Farmers ---
app.post('/api/farmers', auth, allowRoles('owner', 'admin'), async (req, res) => {
  try {
    const code = (req.body.code || '').trim().toUpperCase();
    const name = (req.body.name || '').trim();
    const password = req.body.password || '1234';
    if (!code || !name) return res.status(400).json({ error: 'Code aur Name zaroori hain' });

    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      `INSERT INTO users (username, password_hash, role, name, farmer_code)
       VALUES ($1, $2, 'farmer', $3, $4)
       RETURNING id, username, name, farmer_code`,
      [code.toLowerCase(), hash, name, code]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Yeh Farmer Code pehle se hai' });
    res.status(500).json({ error: 'Farmer add nahi ho saka' });
  }
});

app.get('/api/farmers', auth, allowRoles('owner', 'admin'), async (req, res) => {
  const result = await pool.query(
    `SELECT id, farmer_code AS code, name, username FROM users WHERE role = 'farmer' ORDER BY farmer_code ASC`
  );
  res.json(result.rows);
});

// --- MILK RATE ---
app.get('/api/rate', auth, async (req, res) => {
  const result = await pool.query(`SELECT milk_rate FROM settings WHERE id = 1`);
  res.json({ milk_rate: parseFloat(result.rows[0]?.milk_rate || 50) });
});

app.put('/api/rate', auth, allowRoles('owner'), async (req, res) => {
  const rate = parseFloat(req.body.milk_rate);
  if (Number.isNaN(rate) || rate <= 0) return res.status(400).json({ error: 'Sahi rate daalo' });
  await pool.query(`UPDATE settings SET milk_rate = $1 WHERE id = 1`, [rate]);
  res.json({ milk_rate: rate });
});

// --- PRODUCTS (Owner adds/updates, everyone logged in can view) ---
app.get('/api/products', auth, async (req, res) => {
  const result = await pool.query(`SELECT id, name, category, rate, unit FROM products ORDER BY id DESC`);
  res.json(result.rows);
});

app.post('/api/products', auth, allowRoles('owner'), async (req, res) => {
  const name = (req.body.name || '').trim();
  const category = (req.body.category || 'Dairy Product').trim();
  const rate = parseFloat(req.body.rate);
  const unit = (req.body.unit || 'kg').trim();
  if (!name || Number.isNaN(rate) || rate <= 0) {
    return res.status(400).json({ error: 'Product name aur sahi rate daalo' });
  }
  const result = await pool.query(
    `INSERT INTO products (name, category, rate, unit) VALUES ($1, $2, $3, $4) RETURNING *`,
    [name, category, rate, unit]
  );
  res.status(201).json(result.rows[0]);
});

app.delete('/api/products/:id', auth, allowRoles('owner'), async (req, res) => {
  await pool.query(`DELETE FROM products WHERE id = $1`, [req.params.id]);
  res.json({ success: true });
});

// --- MILK RECORDS ---
app.get('/api/records', auth, async (req, res) => {
  if (req.user.role === 'farmer') {
    const result = await pool.query(
      `SELECT id, farmer_code AS code, farmer_name AS name, qty, rate, amount,
              TO_CHAR(entry_date, 'YYYY-MM-DD') AS date, shift
       FROM milk_records
       WHERE farmer_code = $1
       ORDER BY id DESC`,
      [req.user.farmer_code]
    );
    return res.json(result.rows);
  }

  const result = await pool.query(
    `SELECT id, farmer_code AS code, farmer_name AS name, qty, rate, amount,
            TO_CHAR(entry_date, 'YYYY-MM-DD') AS date, shift, added_by
     FROM milk_records
     ORDER BY id DESC`
  );
  res.json(result.rows);
});

app.post('/api/records', auth, allowRoles('owner', 'admin'), async (req, res) => {
  try {
    const code = (req.body.code || '').trim().toUpperCase();
    const qty = parseFloat(req.body.qty);
    const date = req.body.date;
    const shift = req.body.shift;
    if (!code || !date || !shift || Number.isNaN(qty) || qty <= 0) {
      return res.status(400).json({ error: 'Sabhi fields sahi bharo' });
    }

    const farmerRes = await pool.query(
      `SELECT name FROM users WHERE role = 'farmer' AND farmer_code = $1 LIMIT 1`,
      [code]
    );
    if (farmerRes.rows.length === 0) {
      return res.status(404).json({ error: 'Farmer Code nahi mila. Pehle farmer add karein.' });
    }
    const farmerName = farmerRes.rows[0].name;

    const rateRes = await pool.query(`SELECT milk_rate FROM settings WHERE id = 1`);
    const rate = parseFloat(rateRes.rows[0]?.milk_rate || 50);
    const amount = +(qty * rate).toFixed(2);

    const result = await pool.query(
      `INSERT INTO milk_records (farmer_code, farmer_name, qty, rate, amount, entry_date, shift, added_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING id, farmer_code AS code, farmer_name AS name, qty, rate, amount,
                 TO_CHAR(entry_date, 'YYYY-MM-DD') AS date, shift, added_by`,
      [code, farmerName, qty, rate, amount, date, shift, req.user.username]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Entry save nahi ho saki' });
  }
});

app.delete('/api/records/:id', auth, allowRoles('owner'), async (req, res) => {
  await pool.query(`DELETE FROM milk_records WHERE id = $1`, [req.params.id]);
  res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
initDB()
  .then(() => app.listen(PORT, () => console.log(`Server running on port ${PORT}`)))
  .catch(err => {
    console.error('Startup error:', err);
    process.exit(1);
  });
