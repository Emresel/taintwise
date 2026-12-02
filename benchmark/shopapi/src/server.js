import express from 'express';
import { products } from './routes/products.js';
import { orders } from './routes/orders.js';
import { account } from './routes/account.js';
import { webhooks } from './routes/webhooks.js';
import { admin } from './routes/admin.js';
import { requireUser, requireAdmin } from './lib/auth.js';
import { get, run } from './lib/db.js';

const app = express();
app.use(express.json());

app.use(products);
app.use(admin);
app.use('/admin', requireUser, requireAdmin);
app.use(orders);
app.use(account);
app.use(webhooks);

app.post('/reviews', requireUser, (req, res) => {
  const product = get('SELECT id FROM products WHERE id = ?', [req.body.productId]);
  if (!product) return res.status(404).end();
  run('INSERT INTO reviews (product_id, author, body, approved) VALUES (?, ?, ?, 0)',
    [product.id, req.user.email, String(req.body.text ?? '').slice(0, 2000)]);
  res.status(202).end();
});

app.listen(process.env.PORT ?? 3000);
