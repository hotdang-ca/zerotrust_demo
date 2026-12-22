import { fileURLToPath } from 'node:url';
import { buildApp } from './app.js';
import { runMigrations } from './db/migrate.js';
import { createDbPools, getDefaultDbConfig, withTenantTransaction } from './db/pool.js';

export { buildApp, createDbPools, getDefaultDbConfig, runMigrations, withTenantTransaction };
export type { AppOptions } from './app.js';
export type { DbConfig, DbPools } from './db/pool.js';

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const port = Number.parseInt(process.env.PORT ?? '3001', 10);
  const jwtSecret = process.env.JWT_SECRET ?? 'dev-zero-trust-jwt-secret';
  const pools = createDbPools();
  const app = buildApp({ appPool: pools.appPool, jwtSecret });

  runMigrations()
    .then(() => app.listen({ port, host: '127.0.0.1' }))
    .then((address) => {
      console.log(`Zero-Trust API listening at ${address}`);
    })
    .catch((err) => {
      console.error('Failed to start server:', err);
      process.exitCode = 1;
    });
}
