import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { authenticateRequest } from '../auth/middleware.js';
import { withTenantTransaction } from '../db/pool.js';

export function registerKeyRoutes(
  app: FastifyInstance,
  appPool: Pool,
  jwtSecret: string,
): void {
  app.get('/keys/vault', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'RecordHolder') {
      return reply.code(403).send({ error: 'Only RecordHolders may access the Tenant Vault Key' });
    }

    const vaultKey = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows } = await client.query<{ epoch: number; wrapped_vault_bundle: string }>(
        `SELECT tvk.epoch, tvk.wrapped_vault_bundle
         FROM tenant_vault_keys tvk
         JOIN tenants t ON t.id = tvk.tenant_id
         WHERE tvk.member_id = $1
           AND tvk.is_recovery_slot = false
           AND tvk.epoch = t.current_vault_epoch
         LIMIT 1`,
        [auth.sub],
      );
      return rows[0] ?? null;
    });

    if (!vaultKey) {
      return reply.code(404).send({ error: 'No wrapped Vault Key found for this RecordHolder' });
    }

    return reply.send({
      epoch: vaultKey.epoch,
      wrappedVaultBundle: vaultKey.wrapped_vault_bundle,
    });
  });
}
