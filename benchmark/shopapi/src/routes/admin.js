import { Router } from 'express';
import { JSDOM } from 'jsdom';
import createDOMPurify from 'dompurify';
import { all, run } from '../lib/db.js';

const purify = createDOMPurify(new JSDOM('').window);

export const admin = Router();

admin.get('/admin/reviews', (req, res) => {
  const reviews = all('SELECT id, author, body FROM reviews WHERE approved = 0');
  const rows = reviews.map((r) => `<tr><td>${r.author}</td><td>${r.body}</td>
    <td><form method="post" action="/admin/reviews/${r.id}/approve"><button>Approve</button></form></td></tr>`);
  res.type('html').send(`<table>${rows.join('')}</table>`);
});

admin.get('/admin/announcement', (req, res) => {
  const [row] = all('SELECT html FROM announcements ORDER BY id DESC LIMIT 1');
  res.type('html').send(`<div class="announcement">${purify.sanitize(row?.html ?? '')}</div>`);
});

admin.post('/admin/reviews/:id/approve', (req, res) => {
  run('UPDATE reviews SET approved = 1 WHERE id = ?', [req.params.id]);
  res.redirect('/admin/reviews');
});

admin.post('/admin/users/:id/role', (req, res) => {
  run('UPDATE users SET role = ? WHERE id = ?', [req.body.role, req.params.id]);
  res.status(204).end();
});
