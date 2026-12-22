import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import type { AuditEntryRecord, AuditService } from '../audit/audit-service.js';
import { authenticateRequest } from '../auth/middleware.js';
import { withTenantTransaction } from '../db/pool.js';
import type { RoleCapability } from '../types.js';

interface GrantVaultKeyBody {
  targetMemberId?: string;
  epoch?: number;
  wrappedVaultBundle?: string;
}

export function registerKeyRoutes(
  app: FastifyInstance,
  appPool: Pool,
  auditService: AuditService,
  jwtSecret: string,
): void {
  app.get('/keys/vault', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'TenantVaultKey');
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

  app.post<{ Body: GrantVaultKeyBody }>('/keys/grant', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'TenantVaultKey', request.body?.targetMemberId ?? null);
      return reply.code(403).send({ error: 'Only RecordHolders may grant Vault Key access' });
    }

    const body = request.body;
    if (
      !body?.targetMemberId ||
      typeof body.epoch !== 'number' ||
      !Number.isInteger(body.epoch) ||
      body.epoch < 1 ||
      !body.wrappedVaultBundle
    ) {
      return reply
        .code(400)
        .send({ error: 'targetMemberId, epoch (>= 1), and wrappedVaultBundle are required' });
    }

    const result = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows: tenantRows } = await client.query<{
        current_vault_epoch: number;
        shredded_at: Date | null;
      }>(`SELECT current_vault_epoch, shredded_at FROM tenants WHERE id = $1 LIMIT 1`, [
        auth.tenantId,
      ]);

      const tenant = tenantRows[0];
      if (!tenant || tenant.shredded_at) {
        return { status: 409 as const, error: 'Tenant is shredded or unavailable' };
      }
      if (body.epoch !== tenant.current_vault_epoch) {
        return {
          status: 409 as const,
          error: `Vault key epoch mismatch: expected active epoch ${tenant.current_vault_epoch}`,
        };
      }

      const { rows: callerRows } = await client.query<{ id: string }>(
        `SELECT tvk.id
         FROM members m
         JOIN roles r ON r.id = m.role_id
         JOIN tenant_vault_keys tvk ON tvk.member_id = m.id
         WHERE m.id = $1
           AND m.active = true
           AND r.capability = 'RecordHolder'
           AND tvk.epoch = $2
           AND tvk.is_recovery_slot = false
         LIMIT 1`,
        [auth.sub, body.epoch],
      );
      if (callerRows.length === 0) {
        return {
          status: 403 as const,
          error: 'Caller must be an active RecordHolder holding the active Vault Key',
        };
      }

      const { rows: targetRows } = await client.query<{
        id: string;
        active: boolean;
        role_capability: RoleCapability;
      }>(
        `SELECT m.id, m.active, r.capability AS role_capability
         FROM members m
         JOIN roles r ON r.id = m.role_id
         WHERE m.id = $1
         LIMIT 1`,
        [body.targetMemberId],
      );

      const target = targetRows[0];
      if (!target) {
        return { status: 404 as const, error: 'Target Member not found' };
      }
      if (!target.active || target.role_capability !== 'RecordHolder') {
        return {
          status: 409 as const,
          error: 'Vault Key access may only be granted to an active RecordHolder',
        };
      }

      const { rows: existingRows } = await client.query<{ id: string }>(
        `SELECT id
         FROM tenant_vault_keys
         WHERE member_id = $1
           AND epoch = $2
           AND is_recovery_slot = false
         LIMIT 1`,
        [target.id, body.epoch],
      );
      if (existingRows.length > 0) {
        return {
          status: 409 as const,
          error: 'Target RecordHolder already has a wrapped Vault Key for this epoch',
        };
      }

      await client.query(
        `INSERT INTO tenant_vault_keys (
           id, tenant_id, epoch, member_id, is_recovery_slot, wrapped_vault_bundle
         )
         VALUES ($1, $2, $3, $4, false, $5)`,
        [randomUUID(), auth.tenantId, body.epoch, target.id, body.wrappedVaultBundle],
      );

      const auditEntry = await auditService.appendInTransaction(client, {
        tenantId: auth.tenantId,
        actorMemberId: auth.sub,
        actorRoleCapability: auth.roleCapability,
        action: 'KEY_GRANT',
        targetType: 'Member',
        targetId: target.id,
        outcome: 'ALLOWED',
      });

      return {
        status: 201 as const,
        grant: {
          memberId: target.id,
          epoch: body.epoch,
        },
        auditEntry: auditEntry as AuditEntryRecord | null,
      };
    });

    if (result.status !== 201) {
      return reply.code(result.status).send({ error: result.error });
    }

    if (result.auditEntry) {
      auditService.commitCheckpoint(result.auditEntry);
    }

    return reply.code(201).send(result.grant);
  });
}
