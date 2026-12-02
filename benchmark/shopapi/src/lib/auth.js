import jwt from 'jsonwebtoken';
import { get } from './db.js';

const SECRET = process.env.JWT_SECRET || 'dev-secret';

export const issueToken = (user) => jwt.sign({ sub: user.id, role: user.role }, SECRET, { expiresIn: '1h' });

/** Express middleware: requires a valid bearer token and loads the user. */
export const requireUser = (req, res, next) => {
  const header = req.headers.authorization ?? '';
  try {
    const claims = jwt.verify(header.replace(/^Bearer /, ''), SECRET);
    req.user = get('SELECT id, email, role FROM users WHERE id = ?', [claims.sub]);
    if (!req.user) return res.status(401).end();
    next();
  } catch {
    res.status(401).end();
  }
};

export const requireAdmin = (req, res, next) =>
  req.user?.role === 'admin' ? next() : res.status(403).end();
