require('dotenv').config();
const path = require('path');
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'asha-dairy-dev-secret-change-me';

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl:
    process.env.DATABASE_URL &&
    !process.env.DATABASE_URL.includes('localhost') &&
    !process.env.DATABASE_URL.includes('127.0.0.1')
      ? { rejectUnauthorized: false }
      : false,
});

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Auth & Role Middlewares
// Routes a user may still call before choosing their own password
const ALLOWED_BEFORE_PASSWORD_CHANGE = ['/api/me', '/api/change-password'];

async function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  if (!token) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
  try {
    // Read from the database so that older tokens are also held to the rule
    const { rows } = await pool.query('SELECT must_change_password FROM users WHERE id = $1', [req.user.id]);
    if (!rows.length) {
      return res.status(401).json({ error: 'Invalid or expired token' });
    }
    req.user.must_change_password = rows[0].must_change_password;
    if (req.user.must_change_password && !ALLOWED_BEFORE_PASSWORD_CHANGE.includes(req.path)) {
      return res.status(403).json({ error: 'Please change your password first' });
    }
    next();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    next();
  };
}

// Initialize Database Tables & Default Owner
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS farmers (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      code TEXT UNIQUE,
      phone TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'farmer')),
      farmer_id INTEGER REFERENCES farmers(id) ON DELETE SET NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  // Every new and existing user has to set their own password once
  await pool.query(
    'ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT TRUE'
  );

  await pool.query(`
    CREATE TABLE IF NOT EXISTS products (
      id SERIAL PRIMARY KEY,
      name TEXT UNIQUE NOT NULL,
      price NUMERIC(12,2) NOT NULL DEFAULT 0,
      updated_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS milk_records (
      id SERIAL PRIMARY KEY,
      farmer_id INTEGER NOT NULL REFERENCES farmers(id) ON DELETE CASCADE,
      record_date DATE NOT NULL,
      shift TEXT NOT NULL CHECK (shift IN ('morning', 'evening')),
      liters NUMERIC(10,2) NOT NULL CHECK (liters >= 0),
      rate NUMERIC(10,2) NOT NULL CHECK (rate >= 0),
      amount NUMERIC(12,2) NOT NULL CHECK (amount >= 0),
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS feed_deductions (
      id SERIAL PRIMARY KEY,
      farmer_id INTEGER NOT NULL REFERENCES farmers(id) ON DELETE CASCADE,
      deduction_date DATE NOT NULL,
      item_name TEXT NOT NULL DEFAULT 'Cattle Feed',
      amount NUMERIC(12,2) NOT NULL CHECK (amount >= 0),
      note TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  // Default Owner account (owner / owner123)
  const existingOwner = await pool.query('SELECT id FROM users WHERE username = $1', ['owner']);
  if (!existingOwner.rows.length) {
    const hash = await bcrypt.hash('owner123', 10);
    await pool.query(
      'INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3)',
      ['owner', hash, 'owner']
    );
  }

  // Default Milk Rate product if missing
  await pool.query(
    `INSERT INTO products (name, price) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`,
    ['Milk Rate', 50]
  );
}

// Health check
app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Login (supports username or farmer code)
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    const { rows } = await pool.query(
      `SELECT u.id, u.username, u.password_hash, u.role, u.farmer_id, u.must_change_password
       FROM users u
       LEFT JOIN farmers f ON f.id = u.farmer_id
       WHERE LOWER(u.username) = LOWER($1) OR LOWER(f.code) = LOWER($1)
       LIMIT 1`,
      [String(username).trim()]
    );

    const user = rows[0];
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const ok = await bcrypt.compare(String(password), user.password_hash);
    if (!ok) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const payload = {
      id: user.id,
      username: user.username,
      role: user.role,
      farmer_id: user.farmer_id,
    };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });

    res.json({ token, user: { ...payload, must_change_password: user.must_change_password } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Current user
app.get('/api/me', authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

// Change own password
app.post('/api/change-password', authMiddleware, async (req, res) => {
  try {
    const current = String((req.body || {}).current_password || '');
    const next = String((req.body || {}).new_password || '');
    if (next.length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters' });
    }
    if (next === current) {
      return res.status(400).json({ error: 'New password must be different from the current one' });
    }
    const { rows } = await pool.query('SELECT password_hash FROM users WHERE id = $1', [req.user.id]);
    if (!rows.length || !(await bcrypt.compare(current, rows[0].password_hash))) {
      return res.status(400).json({ error: 'Current password is wrong' });
    }
    await pool.query(
      'UPDATE users SET password_hash = $1, must_change_password = FALSE WHERE id = $2',
      [await bcrypt.hash(next, 10), req.user.id]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Create Admin / Owner user
app.post('/api/users', authMiddleware, requireRole('owner'), async (req, res) => {
  try {
    const { username, password, role } = req.body || {};
    if (!username || !password || !['owner', 'admin'].includes(role)) {
      return res.status(400).json({ error: 'Valid username, password, and role are required' });
    }
    const hash = await bcrypt.hash(String(password), 10);
    const { rows } = await pool.query(
      `INSERT INTO users (username, password_hash, role)
       VALUES ($1, $2, $3)
       RETURNING id, username, role, farmer_id`,
      [String(username).trim(), hash, role]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ error: 'Username already exists' });
    }
    res.status(500).json({ error: err.message });
  }
});

// Farmers
app.get('/api/farmers', authMiddleware, async (req, res) => {
  try {
    if (req.user.role === 'farmer') {
      const { rows } = await pool.query(
        'SELECT id, name, code, phone FROM farmers WHERE id = $1',
        [req.user.farmer_id]
      );
      return res.json(rows);
    }
    const { rows } = await pool.query('SELECT id, name, code, phone FROM farmers ORDER BY id DESC');
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/farmers', authMiddleware, requireRole('owner', 'admin'), async (req, res) => {
  try {
    const { name, code, phone, password } = req.body || {};
    if (!name) {
      return res.status(400).json({ error: 'Farmer name is required' });
    }
    const cleanCode = code ? String(code).trim() : null;
    const { rows } = await pool.query(
      `INSERT INTO farmers (name, code, phone)
       VALUES ($1, $2, $3)
       RETURNING id, name, code, phone`,
      [String(name).trim(), cleanCode, phone ? String(phone).trim() : null]
    );
    const farmer = rows[0];

    // Optional farmer login user if code is provided
    if (cleanCode) {
      const hash = await bcrypt.hash(String(password || '1234'), 10);
      await pool.query(
        `INSERT INTO users (username, password_hash, role, farmer_id)
         VALUES ($1, $2, 'farmer', $3)
         ON CONFLICT (username) DO NOTHING`,
        [cleanCode, hash, farmer.id]
      );
    }

    res.status(201).json(farmer);
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ error: 'Farmer code already exists' });
    }
    res.status(500).json({ error: err.message });
  }
});

// Milk Records
app.get('/api/milk-records', authMiddleware, async (req, res) => {
  try {
    if (req.user.role === 'farmer') {
      const { rows } = await pool.query(
        `SELECT m.id, m.farmer_id, f.name AS farmer_name, m.record_date::text AS record_date,
                m.shift, m.liters, m.rate, m.amount
         FROM milk_records m
         JOIN farmers f ON f.id = m.farmer_id
         WHERE m.farmer_id = $1
         ORDER BY m.record_date DESC, m.id DESC
         LIMIT 200`,
        [req.user.farmer_id]
      );
      return res.json(rows);
    }

    const { rows } = await pool.query(
      `SELECT m.id, m.farmer_id, f.name AS farmer_name, m.record_date::text AS record_date,
              m.shift, m.liters, m.rate, m.amount
       FROM milk_records m
       JOIN farmers f ON f.id = m.farmer_id
       ORDER BY m.record_date DESC, m.id DESC
       LIMIT 200`
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/milk-records', authMiddleware, requireRole('owner', 'admin'), async (req, res) => {
  try {
    const { farmer_id, record_date, shift, liters, rate, amount } = req.body || {};
    const shiftNorm = String(shift || '').toLowerCase();
    if (!farmer_id || !record_date || !['morning', 'evening'].includes(shiftNorm)) {
      return res.status(400).json({ error: 'farmer_id, record_date, and valid shift are required' });
    }
    const l = Number(liters);
    const r = Number(rate);
    const amt = amount !== undefined ? Number(amount) : Number((l * r).toFixed(2));

    const { rows } = await pool.query(
      `INSERT INTO milk_records (farmer_id, record_date, shift, liters, rate, amount)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, farmer_id, record_date::text AS record_date, shift, liters, rate, amount`,
      [Number(farmer_id), record_date, shiftNorm, l, r, amt]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Products & Rates
app.get('/api/products', authMiddleware, async (_req, res) => {
  try {
    const { rows } = await pool.query('SELECT id, name, price FROM products ORDER BY name ASC');
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/products', authMiddleware, requireRole('owner', 'admin'), async (req, res) => {
  try {
    const { name, price } = req.body || {};
    if (!name || price === undefined) {
      return res.status(400).json({ error: 'name and price are required' });
    }
    const { rows } = await pool.query(
      `INSERT INTO products (name, price, updated_at)
       VALUES ($1, $2, NOW())
       ON CONFLICT (name) DO UPDATE SET price = EXCLUDED.price, updated_at = NOW()
       RETURNING id, name, price`,
      [String(name).trim(), Number(price)]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/products/:id', authMiddleware, requireRole('owner'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const raw = (req.body || {}).price;
    const price = Number(raw);
    if (!Number.isInteger(id) || raw === '' || raw === null || !Number.isFinite(price) || price < 0) {
      return res.status(400).json({ error: 'Enter a valid price' });
    }
    const { rows } = await pool.query(
      'UPDATE products SET price = $1, updated_at = NOW() WHERE id = $2 RETURNING id, name, price',
      [price, id]
    );
    if (!rows.length) return res.status(404).json({ error: 'Product not found' });
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/products/:id', authMiddleware, requireRole('owner'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid product' });
    // 'Milk Rate' is re-created at startup, so removing it would not stick
    const { rowCount } = await pool.query("DELETE FROM products WHERE id = $1 AND name <> 'Milk Rate'", [id]);
    if (!rowCount) return res.status(404).json({ error: 'Product not found or cannot be removed' });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Cattle Feed / Deduction (Minus)
app.post('/api/feed-deductions', authMiddleware, requireRole('owner', 'admin'), async (req, res) => {
  try {
    const { farmer_id, deduction_date, item_name, amount, note } = req.body || {};
    if (!farmer_id || !deduction_date || amount === undefined) {
      return res.status(400).json({ error: 'farmer_id, deduction_date, and amount are required' });
    }
    const { rows } = await pool.query(
      `INSERT INTO feed_deductions (farmer_id, deduction_date, item_name, amount, note)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, farmer_id, deduction_date::text AS deduction_date, item_name, amount, note`,
      [
        Number(farmer_id),
        deduction_date,
        item_name ? String(item_name).trim() : 'Cattle Feed',
        Number(amount),
        note ? String(note).trim() : '',
      ]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Date-range Statement + Morning/Evening pivot + Cattle Feed minus
app.get('/api/statements/farmer', authMiddleware, async (req, res) => {
  try {
    const { farmer_id, from, to } = req.query;
    if (!farmer_id || !from || !to) {
      return res.status(400).json({ error: 'farmer_id, from, and to are required' });
    }
    if (req.user.role === 'farmer' && Number(req.user.farmer_id) !== Number(farmer_id)) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    const farmerRes = await pool.query(
      'SELECT id, name, code, phone FROM farmers WHERE id = $1',
      [Number(farmer_id)]
    );
    if (!farmerRes.rows.length) {
      return res.status(404).json({ error: 'Farmer not found' });
    }

    const milkRes = await pool.query(
      `SELECT record_date::text AS record_date, shift, liters, rate, amount
       FROM milk_records
       WHERE farmer_id = $1 AND record_date BETWEEN $2 AND $3
       ORDER BY record_date ASC, shift ASC`,
      [Number(farmer_id), from, to]
    );

    const feedRes = await pool.query(
      `SELECT id, deduction_date::text AS deduction_date, item_name, amount, note
       FROM feed_deductions
       WHERE farmer_id = $1 AND deduction_date BETWEEN $2 AND $3
       ORDER BY deduction_date ASC, id ASC`,
      [Number(farmer_id), from, to]
    );

    const byDate = {};
    let grossMilkAmount = 0;
    let totalLiters = 0;

    for (const r of milkRes.rows) {
      if (!byDate[r.record_date]) {
        byDate[r.record_date] = {
          date: r.record_date,
          morning: { liters: 0, amount: 0 },
          evening: { liters: 0, amount: 0 },
        };
      }
      const shiftKey = String(r.shift || '').toLowerCase() === 'evening' ? 'evening' : 'morning';
      byDate[r.record_date][shiftKey].liters += Number(r.liters || 0);
      byDate[r.record_date][shiftKey].amount += Number(r.amount || 0);
      grossMilkAmount += Number(r.amount || 0);
      totalLiters += Number(r.liters || 0);
    }

    const feedDeductionTotal = feedRes.rows.reduce((sum, f) => sum + Number(f.amount || 0), 0);
    const netPayable = grossMilkAmount - feedDeductionTotal;

    res.json({
      farmer: farmerRes.rows[0],
      from,
      to,
      rows: Object.values(byDate),
      feedItems: feedRes.rows,
      summary: {
        totalLiters: Number(totalLiters.toFixed(2)),
        grossMilkAmount: Number(grossMilkAmount.toFixed(2)),
        feedDeductionTotal: Number(feedDeductionTotal.toFixed(2)),
        netPayable: Number(netPayable.toFixed(2)),
      },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// SPA fallback for frontend routes
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`ASHA Dairy server running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Database initialization failed:', err);
    process.exit(1);
  });
