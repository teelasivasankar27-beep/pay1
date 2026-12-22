import express from 'express';
import Razorpay from 'razorpay';
import crypto from 'node:crypto';
import { createClient } from '@libsql/client';

const { RAZORPAY_KEY_ID: key_id, RAZORPAY_KEY_SECRET: key_secret, PORT = 3000, TURSO_URL, TURSO_TOKEN } = process.env;
const rzp = new Razorpay({ key_id, key_secret });
const db = createClient({ url: TURSO_URL, authToken: TURSO_TOKEN });
const q = async (sql, ...args) => (await db.execute({ sql, args })).rows;
await q('CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, name TEXT, show INTEGER)');
await q('CREATE TABLE IF NOT EXISTS payments(id TEXT PRIMARY KEY, order_id TEXT UNIQUE, contact TEXT, token TEXT)');

const app = express();
app.use(express.json());
app.get('/', (req, res) => res.sendFile('index.html', { root: import.meta.dirname }));
const wrap = fn => (req, res) => fn(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'server' }); });

app.post('/order', wrap(async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 40);
  if (!name) return res.status(400).json({ error: 'name' });
  const order = await rzp.orders.create({ amount: 100, currency: 'INR' }); // 100 paise = ₹1
  await q('INSERT INTO orders VALUES(?,?,?)', order.id, name, req.body.show ? 1 : 0);
  res.json({ key: key_id, orderId: order.id, name });
}));

app.post('/verify', wrap(async (req, res) => {
  const { razorpay_order_id: oid, razorpay_payment_id: pid, razorpay_signature: sig } = req.body;
  const good = crypto.createHmac('sha256', key_secret).update(`${oid}|${pid}`).digest('hex');
  if (sig !== good) return res.status(400).json({ error: 'signature' });
  const p = await rzp.payments.fetch(pid);
  if (p.status !== 'captured' || p.order_id !== oid || Number(p.amount) !== 100)
    return res.status(400).json({ error: 'not captured' });
  await q('INSERT OR IGNORE INTO payments VALUES(?,?,?,?)', pid, oid, String(p.contact || pid), crypto.randomUUID());
  res.json({ token: (await q('SELECT token FROM payments WHERE id=?', pid))[0].token });
}));

app.get('/portal', wrap(async (req, res) => {
  if (!(await q('SELECT 1 FROM payments WHERE token=?', req.get('x-token') || '')).length)
    return res.status(403).json({ error: 'pay first' });
  const [{ n }] = await q('SELECT COUNT(DISTINCT contact) n FROM payments');
  const rows = await q('SELECT o.name FROM payments p JOIN orders o ON o.id=p.order_id WHERE o.show=1 ORDER BY p.rowid DESC LIMIT 100');
  res.json({ count: Number(n), names: rows.map(r => r.name) });
}));
app.listen(PORT, () => console.log('http://localhost:' + PORT));
