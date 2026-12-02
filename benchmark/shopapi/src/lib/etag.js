import { createHash } from 'node:crypto';

/** Cache validator for product images; not used for anything secret. */
export const etagFor = (buffer) => `"${createHash('md5').update(buffer).digest('hex')}"`;
