import Database from 'better-sqlite3';

export const db = new Database(process.env.DB_PATH ?? 'shop.db');

/** Runs a query and returns all rows. `sql` must use ? placeholders for values. */
export const all = (sql, params = []) => db.prepare(sql).all(...params);
export const get = (sql, params = []) => db.prepare(sql).get(...params);
export const run = (sql, params = []) => db.prepare(sql).run(...params);

const PRODUCT_COLUMNS = 'id, name, price_cents, stock';

/** Product listing with optional sorting. */
export const listProducts = (sort = 'name') =>
  all(`SELECT ${PRODUCT_COLUMNS} FROM products ORDER BY ${sort}`);

export const productById = (id) => get(`SELECT ${PRODUCT_COLUMNS} FROM products WHERE id = ?`, [id]);
