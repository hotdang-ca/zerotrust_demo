import { Pool, type PoolClient } from 'pg';

export interface DbConfig {
  adminConnectionString: string;
  appConnectionString: string;
}

export function getDefaultDbConfig(): DbConfig {
  return {
    adminConnectionString:
      process.env.DATABASE_ADMIN_URL ??
      'postgresql://postgres:postgres@localhost:5433/zerotrust',
    appConnectionString:
      process.env.DATABASE_URL ??
      'postgresql://app_user:app_user_pass@localhost:5433/zerotrust',
  };
}

export interface DbPools {
  adminPool: Pool;
  appPool: Pool;
  close: () => Promise<void>;
}

export function createDbPools(config: DbConfig = getDefaultDbConfig()): DbPools {
  const adminPool = new Pool({ connectionString: config.adminConnectionString });
  const appPool = new Pool({ connectionString: config.appConnectionString });

  return {
    adminPool,
    appPool,
    async close() {
      await Promise.all([appPool.end(), adminPool.end()]);
    },
  };
}

export async function withTenantTransaction<T>(
  appPool: Pool,
  tenantId: string,
  fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await appPool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tenantId]);
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
