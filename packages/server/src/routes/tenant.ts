import type { FastifyInstance } from 'fastify';
import type { AuditService } from '../audit/audit-service.js';
import type { RequestAuthenticator } from '../auth/middleware.js';

export function registerTenantRoutes(
  app: FastifyInstance,
  auditService: AuditService,
  authenticate: RequestAuthenticator,
): void {
  app.post('/tenant/shred', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin') {
      await auditService.recordDenied(auth, 'Tenant', auth.tenantId);
      return reply
        .code(403)
        .send({ error: 'Only TenantAdmins may trigger full-Tenant CryptoShredding' });
    }

    const result = await auditService.withAuditedTenantTransaction(
      auth.tenantId,
      async (client, recordAudit) => {
        const { rows: tenantRows } = await client.query<{
          id: string;
          shredded_at: Date | null;
        }>(`SELECT id, shredded_at FROM tenants WHERE id = $1 FOR UPDATE`, [auth.tenantId]);

        const tenant = tenantRows[0];
        if (!tenant || tenant.shredded_at) {
          return { status: 409 as const, error: 'Tenant is already shredded' };
        }

        const { rows: deletedKeys } = await client.query<{ id: string }>(
          `DELETE FROM tenant_vault_keys
           WHERE tenant_id = $1
           RETURNING id`,
          [auth.tenantId],
        );

        const { rows: shreddedRecords } = await client.query<{ id: string }>(
          `UPDATE health_records
           SET wrapped_dek = NULL,
               shredded_at = COALESCE(shredded_at, now())
           WHERE wrapped_dek IS NOT NULL
              OR shredded_at IS NULL
           RETURNING id`,
        );

        const { rows: updatedTenantRows } = await client.query<{
          id: string;
          shredded_at: Date;
        }>(
          `UPDATE tenants
           SET shredded_at = now(),
               rotation_required = false
           WHERE id = $1
           RETURNING id, shredded_at`,
          [auth.tenantId],
        );

        const updatedTenant = updatedTenantRows[0]!;
        await recordAudit({
          actorMemberId: auth.sub,
          actorRoleCapability: auth.roleCapability,
          action: 'SHRED',
          targetType: 'Tenant',
          targetId: updatedTenant.id,
          outcome: 'ALLOWED',
        });

        return {
          status: 200 as const,
          shred: {
            tenantId: updatedTenant.id,
            shreddedAt: updatedTenant.shredded_at.toISOString(),
            destroyedVaultKeyCount: deletedKeys.length,
            shreddedRecordCount: shreddedRecords.length,
          },
        };
      },
    );

    if (result.status !== 200) {
      return reply.code(result.status).send({ error: result.error });
    }

    return reply.send(result.shred);
  });
}
