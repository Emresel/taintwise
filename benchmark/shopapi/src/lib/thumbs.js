import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const run = promisify(execFile);

/** Creates a 200px thumbnail. `id` is a numeric product id. */
export const makeThumbnail = async (id) => {
  const safe = String(Number.parseInt(id, 10));
  await run('convert', ['--', `images/${safe}.png`, '-resize', '200x200', `thumbs/${safe}.png`]);
};
