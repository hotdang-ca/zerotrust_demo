import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Pool } from 'pg';
import { getDefaultDbConfig } from './pool.js';

const currentDir = dirname(fileURLToPath(import.meta.url));
const migrationsDir = join(currentDir, 'migrations');

export async function runMigrations(
  adminConnectionString = getDefaultDbConfig().adminConnectionString,
): Promise<void> {
  const pool = new Pool({ connectionString: adminConnectionString });
  try {
    const files = readdirSync(migrationsDir)
      .filter((file) => file.endsWith('.sql'))
      .sort();

    for (const file of files) {
      const sql = readFileSync(join(migrationsDir, file), 'utf8');
      await pool.query(sql);
    }
  } finally {
    await pool.end();
  }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  runMigrations()
    .then(() => {
      console.log('Migrations applied successfully.');
    })
    .catch((err) => {
      console.error('Migration failed:', err);
      process.exitCode = 1;
    });
}
