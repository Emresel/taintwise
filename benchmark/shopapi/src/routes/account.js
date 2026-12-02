import { Router } from 'express';
import { get, run } from '../lib/db.js';
import { requireUser } from '../lib/auth.js';

export const account = Router();
account.use(requireUser);

account.get('/me', (req, res) => res.json(req.user));

account.patch('/me', (req, res) => {
  const user = get('SELECT * FROM users WHERE id = ?', [req.user.id]);
  Object.assign(user, req.body);
  run('UPDATE users SET email = ?, name = ?, role = ? WHERE id = ?', [user.email, user.name, user.role, user.id]);
  res.json({ id: user.id, email: user.email, name: user.name, role: user.role });
});

const ALLOWED_RETURN = new Map([['orders', '/orders'], ['profile', '/me']]);

account.get('/continue', (req, res) => {
  res.redirect(ALLOWED_RETURN.get(req.query.to) ?? '/');
});
