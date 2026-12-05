require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('./db');

const app = express();
app.use(cors());
app.use(express.json());

// Token check karne wala helper
function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.userId = jwt.verify(token, process.env.JWT_SECRET).id;
    next();
  } catch (e) {
    res.status(401).json({ error: 'Login karo pehle' });
  }
}

// Signup (dummy OTP: 123456)
app.post('/signup', async (req, res) => {
  const { phone, name, otp } = req.body;
  if (otp !== '123456') return res.status(400).json({ error: 'Galat OTP' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const u = await client.query(
      'INSERT INTO users (phone, name) VALUES ($1, $2) RETURNING id',
      [phone, name]
    );
    await client.query('INSERT INTO wallets (user_id) VALUES ($1)', [u.rows[0].id]);
    await client.query('COMMIT');
    res.json({ message: 'Signup ho gaya', userId: u.rows[0].id });
  } catch (e) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: 'Phone pehle se registered hai' });
  } finally {
    client.release();
  }
});

// PIN set karna
app.post('/set-pin', async (req, res) => {
  const { userId, pin } = req.body;
  if (!/^\d{4,6}$/.test(pin)) return res.status(400).json({ error: 'PIN 4-6 digit ka hona chahiye' });
  const hash = await bcrypt.hash(pin, 10);
  await pool.query('UPDATE users SET pin_hash = $1 WHERE id = $2', [hash, userId]);
  res.json({ message: 'PIN set ho gaya' });
});

// Login (phone + dummy OTP)
app.post('/login', async (req, res) => {
  const { phone, otp } = req.body;
  if (otp !== '123456') return res.status(400).json({ error: 'Galat OTP' });
  const r = await pool.query('SELECT id, name FROM users WHERE phone = $1', [phone]);
  if (!r.rows.length) return res.status(404).json({ error: 'User nahi mila' });
  const token = jwt.sign({ id: r.rows[0].id }, process.env.JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, name: r.rows[0].name });
});

// Balance dekhna
app.get('/balance', auth, async (req, res) => {
  const r = await pool.query('SELECT balance FROM wallets WHERE user_id = $1', [req.userId]);
  res.json({ balance: r.rows[0].balance });
});

// Paise bhejna
app.post('/send', auth, async (req, res) => {
  const { toPhone, amount, pin, note } = req.body;
  const amt = Number(amount);
  if (!(amt > 0)) return res.status(400).json({ error: 'Amount galat hai' });

  const client = await pool.connect();
  try {
    const me = await client.query('SELECT pin_hash FROM users WHERE id = $1', [req.userId]);
    if (!me.rows[0].pin_hash || !(await bcrypt.compare(String(pin), me.rows[0].pin_hash)))
      return res.status(403).json({ error: 'Galat PIN' });

    const to = await client.query('SELECT id FROM users WHERE phone = $1', [toPhone]);
    if (!to.rows.length) return res.status(404).json({ error: 'Receiver nahi mila' });
    const toId = to.rows[0].id;
    if (toId === req.userId) return res.status(400).json({ error: 'Khud ko paise nahi bhej sakte' });

    await client.query('BEGIN');
    // Dono wallets ko fixed order mein lock karo (deadlock se bachne ke liye)
    await client.query('SELECT id FROM wallets WHERE user_id = ANY($1) ORDER BY user_id FOR UPDATE', [[req.userId, toId]]);
    const bal = await client.query('SELECT balance FROM wallets WHERE user_id = $1', [req.userId]);
    if (Number(bal.rows[0].balance) < amt) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Balance kam hai' });
    }
    await client.query('UPDATE wallets SET balance = balance - $1 WHERE user_id = $2', [amt, req.userId]);
    await client.query('UPDATE wallets SET balance = balance + $1 WHERE user_id = $2', [amt, toId]);
    await client.query(
      'INSERT INTO transactions (sender_id, receiver_id, amount, note) VALUES ($1,$2,$3,$4)',
      [req.userId, toId, amt, note || null]
    );
    await client.query('COMMIT');
    res.json({ message: 'Paise bhej diye' });
  } catch (e) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'Kuch gadbad hui' });
  } finally {
    client.release();
  }
});
// Transaction history
app.get('/history', auth, async (req, res) => {
  const r = await pool.query(
    `SELECT t.id, t.amount, t.note, t.status, t.created_at,
            s.name AS sender_name, s.phone AS sender_phone,
            r.name AS receiver_name, r.phone AS receiver_phone,
            CASE WHEN t.sender_id = $1 THEN 'SENT' ELSE 'RECEIVED' END AS type
     FROM transactions t
     JOIN users s ON s.id = t.sender_id
     JOIN users r ON r.id = t.receiver_id
     WHERE t.sender_id = $1 OR t.receiver_id = $1
     ORDER BY t.created_at DESC
     LIMIT 50`,
    [req.userId]
  );
  res.json(r.rows);
});
app.listen(3000, () => console.log('Server chal raha hai: 3000'));