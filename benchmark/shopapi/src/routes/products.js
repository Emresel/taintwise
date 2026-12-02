import { Router } from 'express';
import { listProducts, productById } from '../lib/db.js';
import { makeThumbnail } from '../lib/thumbs.js';

export const products = Router();

products.get('/products', (req, res) => {
  res.json(listProducts(req.query.sort));
});

products.get('/products/:id', (req, res) => {
  const product = productById(req.params.id);
  return product ? res.json(product) : res.status(404).end();
});

products.post('/products/:id/thumbnail', async (req, res) => {
  await makeThumbnail(req.params.id);
  res.status(204).end();
});
