import { Router } from 'express';
import { run } from '../lib/db.js';
import { requireUser } from '../lib/auth.js';

export const webhooks = Router();
webhooks.use(requireUser);

webhooks.post('/webhooks', (req, res) => {
  run('INSERT INTO webhooks (user_id, url) VALUES (?, ?)', [req.user.id, req.body.url]);
  res.status(201).end();
});

webhooks.post('/webhooks/test', async (req, res) => {
  const { url } = req.body;
  if (!url.startsWith('https://')) return res.status(400).json({ error: 'https only' });
  const response = await fetch(url, { method: 'POST', body: JSON.stringify({ ping: true }) });
  res.json({ status: response.status, body: await response.text() });
});
