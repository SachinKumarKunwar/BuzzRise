require('dotenv').config();
const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Razorpay = require('razorpay');
const crypto = require('crypto');
const helmet = require('helmet');
const cors = require('cors');
const compression = require('compression');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-key';

// ─── Middleware ───
app.use(compression());
app.use(cors());
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── Database Setup ───
const db = new Database(path.join(__dirname, 'buzzrise.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    phone TEXT,
    role TEXT DEFAULT 'user',
    balance REAL DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT,
    rate_per_1000 REAL NOT NULL,
    min_quantity INTEGER DEFAULT 100,
    max_quantity INTEGER DEFAULT 100000,
    is_active INTEGER DEFAULT 1,
    delivery_time TEXT DEFAULT '0-24 hours',
    icon TEXT DEFAULT 'users'
  );

  CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    service_id INTEGER NOT NULL,
    link TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    amount REAL NOT NULL,
    status TEXT DEFAULT 'pending',
    payment_id TEXT,
    razorpay_order_id TEXT,
    razorpay_payment_id TEXT,
    razorpay_signature TEXT,
    smm_order_id TEXT,
    start_count INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (service_id) REFERENCES services(id)
  );

  CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    order_id INTEGER,
    razorpay_order_id TEXT,
    razorpay_payment_id TEXT,
    razorpay_signature TEXT,
    amount REAL NOT NULL,
    currency TEXT DEFAULT 'INR',
    status TEXT DEFAULT 'created',
    method TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS site_settings (
    key TEXT PRIMARY KEY,
    value TEXT
  );
`);

// ─── Seed default services if empty ───
const serviceCount = db.prepare('SELECT COUNT(*) as count FROM services').get();
if (serviceCount.count === 0) {
  const insertService = db.prepare(`
    INSERT INTO services (name, category, description, rate_per_1000, min_quantity, max_quantity, delivery_time, icon)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const defaultServices = [
    ['Instagram Followers', 'followers', 'High quality Instagram followers - real looking profiles with posts & bio', 100, 100, 100000, '0-6 hours', 'users'],
    ['Instagram Likes', 'likes', 'Instant likes on your posts from real looking accounts', 50, 50, 50000, '0-1 hours', 'heart'],
    ['Instagram Views', 'views', 'Video views & reel views - fast delivery', 30, 100, 1000000, '0-1 hours', 'eye'],
    ['Instagram Story Views', 'story_views', 'Boost your story views and reach', 20, 100, 100000, '0-2 hours', 'play'],
    ['Instagram Comments', 'comments', 'Custom or random positive comments on your posts', 500, 10, 5000, '1-12 hours', 'message'],
    ['Instagram Saves', 'saves', 'Get saves on your posts to boost algorithm ranking', 80, 50, 50000, '0-6 hours', 'bookmark'],
  ];
  const insertMany = db.transaction((services) => {
    for (const s of services) insertService.run(...s);
  });
  insertMany(defaultServices);
}

// ─── Seed admin user if none ───
const adminExists = db.prepare("SELECT COUNT(*) as count FROM users WHERE role='admin'").get();
if (adminExists.count === 0) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD || 'admin123', 10);
  db.prepare("INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, 'admin')").run(
    'Admin', process.env.ADMIN_EMAIL || 'admin@buzzrise.in', hash
  );
}

// ─── Razorpay Instance ───
let razorpay;
try {
  razorpay = new Razorpay({
    key_id: process.env.RAZORPAY_KEY_ID || 'rzp_test_placeholder',
    key_secret: process.env.RAZORPAY_KEY_SECRET || 'placeholder_secret',
  });
} catch (e) {
  console.warn('Razorpay not configured. Payments will fail until .env is set up.');
}

// ─── Auth Middleware ───
function authenticate(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Login required' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
}

// ═══════════════════════════════════════════
//  PUBLIC API
// ═══════════════════════════════════════════

// Get all active services (public)
app.get('/api/services', (req, res) => {
  const services = db.prepare('SELECT * FROM services WHERE is_active = 1').all();
  res.json(services);
});

// ═══════════════════════════════════════════
//  AUTH ROUTES
// ═══════════════════════════════════════════

app.post('/api/auth/register', (req, res) => {
  try {
    const { name, email, password, phone } = req.body;
    if (!name || !email || !password) return res.status(400).json({ error: 'Name, email and password required' });
    if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) return res.status(409).json({ error: 'Email already registered' });

    const hash = bcrypt.hashSync(password, 10);
    const result = db.prepare('INSERT INTO users (name, email, password, phone) VALUES (?, ?, ?, ?)').run(name, email, hash, phone || null);

    const token = jwt.sign({ id: result.lastInsertRowid, email, role: 'user', name }, JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ token, user: { id: result.lastInsertRowid, name, email, role: 'user' } });
  } catch (err) {
    res.status(500).json({ error: 'Registration failed' });
  }
});

app.post('/api/auth/login', (req, res) => {
  try {
    const { email, password } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user || !bcrypt.compareSync(password, user.password)) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    const token = jwt.sign({ id: user.id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (err) {
    res.status(500).json({ error: 'Login failed' });
  }
});

app.get('/api/auth/me', authenticate, (req, res) => {
  const user = db.prepare('SELECT id, name, email, phone, role, balance, created_at FROM users WHERE id = ?').get(req.user.id);
  res.json(user);
});

// ═══════════════════════════════════════════
//  ORDER ROUTES
// ═══════════════════════════════════════════

app.post('/api/orders', authenticate, async (req, res) => {
  try {
    const { service_id, link, quantity } = req.body;
    if (!service_id || !link || !quantity) return res.status(400).json({ error: 'service_id, link, and quantity are required' });

    const service = db.prepare('SELECT * FROM services WHERE id = ? AND is_active = 1').get(service_id);
    if (!service) return res.status(404).json({ error: 'Service not found' });

    if (quantity < service.min_quantity || quantity > service.max_quantity) {
      return res.status(400).json({ error: `Quantity must be between ${service.min_quantity} and ${service.max_quantity}` });
    }

    const amount = Math.ceil((quantity / 1000) * service.rate_per_1000);

    // Create Razorpay order
    const rzpOrder = await razorpay.orders.create({
      amount: amount * 100, // paise
      currency: 'INR',
      receipt: `order_${Date.now()}`,
      notes: { service: service.name, quantity, link },
    });

    // Save order
    const result = db.prepare(`
      INSERT INTO orders (user_id, service_id, link, quantity, amount, status, razorpay_order_id)
      VALUES (?, ?, ?, ?, ?, 'awaiting_payment', ?)
    `).run(req.user.id, service_id, link, quantity, amount, rzpOrder.id);

    // Save payment record
    db.prepare(`
      INSERT INTO payments (user_id, order_id, razorpay_order_id, amount, status)
      VALUES (?, ?, ?, ?, 'created')
    `).run(req.user.id, result.lastInsertRowid, rzpOrder.id, amount);

    res.status(201).json({
      order_id: result.lastInsertRowid,
      amount,
      razorpay_order_id: rzpOrder.id,
      razorpay_key: process.env.RAZORPAY_KEY_ID,
      currency: 'INR',
      service: service.name,
      quantity,
    });
  } catch (err) {
    console.error('Order creation error:', err);
    res.status(500).json({ error: 'Failed to create order' });
  }
});

// Verify Razorpay payment
app.post('/api/orders/verify', authenticate, (req, res) => {
  try {
    const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;

    const expectedSignature = crypto
      .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
      .update(`${razorpay_order_id}|${razorpay_payment_id}`)
      .digest('hex');

    if (expectedSignature !== razorpay_signature) {
      return res.status(400).json({ error: 'Payment verification failed' });
    }

    // Update order
    db.prepare(`
      UPDATE orders SET status = 'processing', razorpay_payment_id = ?, razorpay_signature = ?, updated_at = CURRENT_TIMESTAMP
      WHERE razorpay_order_id = ? AND user_id = ?
    `).run(razorpay_payment_id, razorpay_signature, razorpay_order_id, req.user.id);

    // Update payment
    db.prepare(`
      UPDATE payments SET status = 'paid', razorpay_payment_id = ?, razorpay_signature = ?, method = 'razorpay'
      WHERE razorpay_order_id = ?
    `).run(razorpay_payment_id, razorpay_signature, razorpay_order_id);

    // TODO: Trigger SMM panel API for auto-fulfillment
    // triggerSmmOrder(order);

    const order = db.prepare('SELECT * FROM orders WHERE razorpay_order_id = ?').get(razorpay_order_id);
    res.json({ success: true, order });
  } catch (err) {
    console.error('Verification error:', err);
    res.status(500).json({ error: 'Payment verification failed' });
  }
});

// Get user's orders
app.get('/api/orders', authenticate, (req, res) => {
  const orders = db.prepare(`
    SELECT o.*, s.name as service_name, s.category
    FROM orders o JOIN services s ON o.service_id = s.id
    WHERE o.user_id = ?
    ORDER BY o.created_at DESC
  `).all(req.user.id);
  res.json(orders);
});

// Get single order
app.get('/api/orders/:id', authenticate, (req, res) => {
  const order = db.prepare(`
    SELECT o.*, s.name as service_name, s.category
    FROM orders o JOIN services s ON o.service_id = s.id
    WHERE o.id = ? AND o.user_id = ?
  `).get(req.params.id, req.user.id);
  if (!order) return res.status(404).json({ error: 'Order not found' });
  res.json(order);
});

// ═══════════════════════════════════════════
//  RAZORPAY WEBHOOK (server-to-server)
// ═══════════════════════════════════════════

app.post('/api/webhook/razorpay', express.raw({ type: 'application/json' }), (req, res) => {
  try {
    const signature = req.headers['x-razorpay-signature'];
    const expectedSignature = crypto
      .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
      .update(JSON.stringify(req.body))
      .digest('hex');

    if (signature === expectedSignature) {
      const event = req.body;
      if (event.event === 'payment.captured') {
        const paymentEntity = event.payload.payment.entity;
        db.prepare("UPDATE payments SET status = 'captured' WHERE razorpay_payment_id = ?")
          .run(paymentEntity.id);
        db.prepare("UPDATE orders SET status = 'processing' WHERE razorpay_payment_id = ?")
          .run(paymentEntity.id);
      }
    }
    res.json({ status: 'ok' });
  } catch (err) {
    console.error('Webhook error:', err);
    res.status(500).json({ status: 'error' });
  }
});

// ═══════════════════════════════════════════
//  ADMIN ROUTES
// ═══════════════════════════════════════════

app.get('/api/admin/stats', authenticate, requireAdmin, (req, res) => {
  const totalOrders = db.prepare('SELECT COUNT(*) as count FROM orders').get().count;
  const totalRevenue = db.prepare("SELECT COALESCE(SUM(amount), 0) as total FROM orders WHERE status IN ('processing', 'completed')").get().total;
  const totalUsers = db.prepare("SELECT COUNT(*) as count FROM users WHERE role = 'user'").get().count;
  const pendingOrders = db.prepare("SELECT COUNT(*) as count FROM orders WHERE status = 'processing'").get().count;
  const todayOrders = db.prepare("SELECT COUNT(*) as count FROM orders WHERE date(created_at) = date('now')").get().count;
  const todayRevenue = db.prepare("SELECT COALESCE(SUM(amount), 0) as total FROM orders WHERE date(created_at) = date('now') AND status IN ('processing', 'completed')").get().total;

  const recentOrders = db.prepare(`
    SELECT o.*, u.name as user_name, u.email as user_email, s.name as service_name
    FROM orders o
    JOIN users u ON o.user_id = u.id
    JOIN services s ON o.service_id = s.id
    ORDER BY o.created_at DESC LIMIT 20
  `).all();

  const revenueByDay = db.prepare(`
    SELECT date(created_at) as date, SUM(amount) as revenue, COUNT(*) as orders
    FROM orders WHERE status IN ('processing', 'completed')
    GROUP BY date(created_at) ORDER BY date DESC LIMIT 30
  `).all();

  res.json({ totalOrders, totalRevenue, totalUsers, pendingOrders, todayOrders, todayRevenue, recentOrders, revenueByDay });
});

app.get('/api/admin/orders', authenticate, requireAdmin, (req, res) => {
  const { status, page = 1 } = req.query;
  const limit = 50;
  const offset = (page - 1) * limit;

  let query = `SELECT o.*, u.name as user_name, u.email as user_email, s.name as service_name
    FROM orders o JOIN users u ON o.user_id = u.id JOIN services s ON o.service_id = s.id`;
  const params = [];

  if (status) {
    query += ' WHERE o.status = ?';
    params.push(status);
  }
  query += ' ORDER BY o.created_at DESC LIMIT ? OFFSET ?';
  params.push(limit, offset);

  const orders = db.prepare(query).all(...params);
  res.json(orders);
});

app.patch('/api/admin/orders/:id', authenticate, requireAdmin, (req, res) => {
  const { status } = req.body;
  const validStatuses = ['pending', 'awaiting_payment', 'processing', 'in_progress', 'completed', 'partial', 'cancelled', 'refunded'];
  if (!validStatuses.includes(status)) return res.status(400).json({ error: 'Invalid status' });

  db.prepare('UPDATE orders SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(status, req.params.id);
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id);
  res.json(order);
});

app.get('/api/admin/users', authenticate, requireAdmin, (req, res) => {
  const users = db.prepare(`
    SELECT u.id, u.name, u.email, u.phone, u.role, u.created_at,
      (SELECT COUNT(*) FROM orders WHERE user_id = u.id) as order_count,
      (SELECT COALESCE(SUM(amount), 0) FROM orders WHERE user_id = u.id AND status IN ('processing','completed')) as total_spent
    FROM users u ORDER BY u.created_at DESC
  `).all();
  res.json(users);
});

app.get('/api/admin/services', authenticate, requireAdmin, (req, res) => {
  const services = db.prepare('SELECT * FROM services ORDER BY id').all();
  res.json(services);
});

app.put('/api/admin/services/:id', authenticate, requireAdmin, (req, res) => {
  const { name, rate_per_1000, min_quantity, max_quantity, is_active, delivery_time, description } = req.body;
  db.prepare(`
    UPDATE services SET name=?, rate_per_1000=?, min_quantity=?, max_quantity=?, is_active=?, delivery_time=?, description=?
    WHERE id=?
  `).run(name, rate_per_1000, min_quantity, max_quantity, is_active ? 1 : 0, delivery_time, description, req.params.id);
  res.json({ success: true });
});

app.post('/api/admin/services', authenticate, requireAdmin, (req, res) => {
  const { name, category, description, rate_per_1000, min_quantity, max_quantity, delivery_time, icon } = req.body;
  const result = db.prepare(`
    INSERT INTO services (name, category, description, rate_per_1000, min_quantity, max_quantity, delivery_time, icon)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(name, category, description, rate_per_1000, min_quantity || 100, max_quantity || 100000, delivery_time || '0-24 hours', icon || 'star');
  res.status(201).json({ id: result.lastInsertRowid });
});

// ─── SEO: Sitemap ───
app.get('/sitemap.xml', (req, res) => {
  const baseUrl = process.env.BASE_URL || `http://localhost:${PORT}`;
  res.header('Content-Type', 'application/xml');
  res.send(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${baseUrl}/</loc><changefreq>daily</changefreq><priority>1.0</priority></url>
  <url><loc>${baseUrl}/login.html</loc><changefreq>monthly</changefreq><priority>0.5</priority></url>
  <url><loc>${baseUrl}/register.html</loc><changefreq>monthly</changefreq><priority>0.6</priority></url>
</urlset>`);
});

// ─── Robots.txt ───
app.get('/robots.txt', (req, res) => {
  res.type('text/plain');
  res.send(`User-agent: *\nAllow: /\nSitemap: ${process.env.BASE_URL || `http://localhost:${PORT}`}/sitemap.xml`);
});

// ─── SPA fallback ───
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Not found' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ─── Start Server ───
app.listen(PORT, () => {
  console.log(`\n  🚀 BuzzRise server running at http://localhost:${PORT}`);
  console.log(`  📊 Admin panel: http://localhost:${PORT}/admin.html`);
  console.log(`  🔑 Default admin: ${process.env.ADMIN_EMAIL || 'admin@buzzrise.in'}\n`);
});
