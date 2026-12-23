import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool, PoolClient } from 'pg';
import type { AuditService } from '../audit/audit-service.js';
import type { RequestAuthenticator } from '../auth/middleware.js';
import { withTenantTransaction } from '../db/pool.js';
import type { KeyProviderKind, RoleCapability } from '../types.js';

interface GrantVaultKeyBody {
  targetMemberId?: string;
  epoch?: number;
  wrappedVaultBundle?: string;
}

interface RotateVaultKeyBody {
  newEpoch?: number;
  memberWrappedVaultBundles?: Array<{
    memberId?: string;
    wrappedVaultBundle?: string;
  }>;
  recoveryWrappedVaultBundle?: string;
  kmsWrappedVaultBundle?: string;
  rewrappedRecords?: Array<{
    healthRecordId?: string;
    wrappedDek?: string;
  }>;
}

type VaultEpochSlots =
  | {
      kind: 'client-asymmetric';
      memberBundles: Map<string, string>;
      recoveryWrappedVaultBundle: string;
    }
  | {
      kind: 'tenant-kms';
      kmsWrappedVaultBundle: string;
    };

interface RecoverVaultKeyBody {
  newEpoch?: number;
  targetMemberId?: string;
  targetWrappedVaultBundle?: string;
  recoveryWrappedVaultBundle?: string;
  rewrappedRecords?: Array<{
    healthRecordId?: string;
    wrappedDek?: string;
  }>;
}

function parseRewrappedRecords(
  items: Array<{ healthRecordId?: string; wrappedDek?: string }>,
): Map<string, string> | null {
  const rewrappedMap = new Map<string, string>();
  for (const item of items) {
    if (!item?.healthRecordId || !item.wrappedDek || rewrappedMap.has(item.healthRecordId)) {
      return null;
    }
    rewrappedMap.set(item.healthRecordId, item.wrappedDek);
  }
  return rewrappedMap;
}

async function applyVaultEpochTransition(
  client: PoolClient,
  params: {
    tenantId: string;
    newEpoch: number;
    slots: VaultEpochSlots;
    rewrappedMap: Map<string, string>;
  },
): Promise<{ status: 200 } | { status: 409; error: string }> {
  const { rows: activeRecords } = await client.query<{ id: string }>(
    `SELECT id
     FROM health_records
     WHERE shredded_at IS NULL
       AND wrapped_dek IS NOT NULL
     FOR UPDATE`,
  );

  const expectedRecordIds = new Set(activeRecords.map((r) => r.id));
  if (
    params.rewrappedMap.size !== expectedRecordIds.size ||
    [...expectedRecordIds].some((id) => !params.rewrappedMap.has(id))
  ) {
    return {
      status: 409,
      error: 'Re-wrapped DEKs must cover the exact set of non-shredded HealthRecords',
    };
  }

  await client.query(`DELETE FROM tenant_vault_keys WHERE epoch < $1`, [params.newEpoch]);

  if (params.slots.kind === 'tenant-kms') {
    await client.query(
      `INSERT INTO tenant_vault_keys (
         id, tenant_id, epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle
       )
       VALUES ($1, $2, $3, NULL, false, true, $4)`,
      [randomUUID(), params.tenantId, params.newEpoch, params.slots.kmsWrappedVaultBundle],
    );
  } else {
    for (const [memberId, wrappedVaultBundle] of params.slots.memberBundles) {
      await client.query(
        `INSERT INTO tenant_vault_keys (
           id, tenant_id, epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle
         )
         VALUES ($1, $2, $3, $4, false, false, $5)`,
        [randomUUID(), params.tenantId, params.newEpoch, memberId, wrappedVaultBundle],
      );
    }

    await client.query(
      `INSERT INTO tenant_vault_keys (
         id, tenant_id, epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle
       )
       VALUES ($1, $2, $3, NULL, true, false, $4)`,
      [randomUUID(), params.tenantId, params.newEpoch, params.slots.recoveryWrappedVaultBundle],
    );
  }

  for (const [healthRecordId, wrappedDek] of params.rewrappedMap) {
    await client.query(
      `UPDATE health_records
       SET wrapped_dek = $1,
           vault_key_epoch = $2
       WHERE id = $3`,
      [wrappedDek, params.newEpoch, healthRecordId],
    );
  }

  await client.query(
    `UPDATE tenants
     SET current_vault_epoch = $1,
         rotation_required = false
     WHERE id = $2`,
    [params.newEpoch, params.tenantId],
  );

  return { status: 200 };
}

async function callerHoldsActiveVaultKey(
  client: PoolClient,
  memberId: string,
  epoch: number,
): Promise<boolean> {
  const { rows } = await client.query<{ id: string }>(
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
    [memberId, epoch],
  );
  return rows.length > 0;
}

export function registerKeyRoutes(
  app: FastifyInstance,
  appPool: Pool,
  auditService: AuditService,
  authenticate: RequestAuthenticator,
): void {
  app.get('/keys/vault', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'TenantVaultKey');
      return reply.code(403).send({ error: 'Only RecordHolders may access the Tenant Vault Key' });
    }

    const vaultKey = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows: tenantRows } = await client.query<{
        current_vault_epoch: number;
        rotation_required: boolean;
        key_provider_kind: KeyProviderKind;
        kms_endpoint: string | null;
        kms_key_uri: string | null;
      }>(
        `SELECT current_vault_epoch, rotation_required, key_provider_kind, kms_endpoint, kms_key_uri
         FROM tenants
         WHERE id = $1
         LIMIT 1`,
        [auth.tenantId],
      );
      const tenant = tenantRows[0];
      if (!tenant) {
        return null;
      }

      if (tenant.key_provider_kind === 'tenant-kms') {
        const { rows } = await client.query<{
          epoch: number;
          wrapped_vault_bundle: string;
        }>(
          `SELECT epoch, wrapped_vault_bundle
           FROM tenant_vault_keys
           WHERE is_kms_slot = true
             AND is_recovery_slot = false
             AND member_id IS NULL
             AND epoch = $1
           LIMIT 1`,
          [tenant.current_vault_epoch],
        );
        const slot = rows[0];
        if (!slot) {
          return null;
        }
        return {
          epoch: slot.epoch,
          wrappedVaultBundle: slot.wrapped_vault_bundle,
          rotationRequired: tenant.rotation_required,
          keyProviderKind: tenant.key_provider_kind,
          kmsEndpoint: tenant.kms_endpoint,
          kmsKeyUri: tenant.kms_key_uri,
        };
      }

      const { rows } = await client.query<{
        epoch: number;
        wrapped_vault_bundle: string;
      }>(
        `SELECT epoch, wrapped_vault_bundle
         FROM tenant_vault_keys
         WHERE member_id = $1
           AND is_recovery_slot = false
           AND is_kms_slot = false
           AND epoch = $2
         LIMIT 1`,
        [auth.sub, tenant.current_vault_epoch],
      );
      const slot = rows[0];
      if (!slot) {
        return null;
      }
      return {
        epoch: slot.epoch,
        wrappedVaultBundle: slot.wrapped_vault_bundle,
        rotationRequired: tenant.rotation_required,
        keyProviderKind: tenant.key_provider_kind,
        kmsEndpoint: null,
        kmsKeyUri: null,
      };
    });

    if (!vaultKey) {
      return reply.code(404).send({ error: 'No wrapped Vault Key found for this RecordHolder' });
    }

    return reply.send(vaultKey);
  });

  app.get('/keys/rotation-context', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'TenantVaultKey');
      return reply
        .code(403)
        .send({ error: 'Only RecordHolders may inspect Vault Key rotation context' });
    }

    const context = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows: tenantRows } = await client.query<{
        current_vault_epoch: number;
        rotation_required: boolean;
        shredded_at: Date | null;
        key_provider_kind: KeyProviderKind;
        kms_endpoint: string | null;
        kms_key_uri: string | null;
      }>(
        `SELECT current_vault_epoch, rotation_required, shredded_at,
                key_provider_kind, kms_endpoint, kms_key_uri
         FROM tenants
         WHERE id = $1
         LIMIT 1`,
        [auth.tenantId],
      );
      const tenant = tenantRows[0];
      if (!tenant || tenant.shredded_at) {
        return null;
      }

      const activeRecordHolders =
        tenant.key_provider_kind === 'tenant-kms'
          ? []
          : (
              await client.query<{
                id: string;
                email: string;
                public_key: string;
              }>(
                `SELECT m.id, m.email, m.public_key
                 FROM members m
                 JOIN roles r ON r.id = m.role_id
                 JOIN tenant_vault_keys tvk ON tvk.member_id = m.id
                 WHERE m.active = true
                   AND r.capability = 'RecordHolder'
                   AND tvk.epoch = $1
                   AND tvk.is_recovery_slot = false
                   AND tvk.is_kms_slot = false
                 ORDER BY m.email ASC`,
                [tenant.current_vault_epoch],
              )
            ).rows.map((h) => ({
              memberId: h.id,
              email: h.email,
              publicKey: h.public_key,
            }));

      const { rows: recordRows } = await client.query<{
        id: string;
        wrapped_dek: string;
        vault_key_epoch: number;
      }>(
        `SELECT id, wrapped_dek, vault_key_epoch
         FROM health_records
         WHERE shredded_at IS NULL
           AND wrapped_dek IS NOT NULL
         ORDER BY created_at ASC`,
      );

      return {
        currentEpoch: tenant.current_vault_epoch,
        rotationRequired: tenant.rotation_required,
        keyProviderKind: tenant.key_provider_kind,
        kmsEndpoint: tenant.key_provider_kind === 'tenant-kms' ? tenant.kms_endpoint : null,
        kmsKeyUri: tenant.key_provider_kind === 'tenant-kms' ? tenant.kms_key_uri : null,
        activeRecordHolders,
        recordsToRewrap: recordRows.map((r) => ({
          id: r.id,
          wrappedDek: r.wrapped_dek,
          vaultKeyEpoch: r.vault_key_epoch,
        })),
      };
    });

    if (!context) {
      return reply.code(409).send({ error: 'Tenant is shredded or unavailable' });
    }

    return reply.send(context);
  });

  app.post<{ Body: GrantVaultKeyBody }>('/keys/grant', async (request, reply) => {
    const auth = await authenticate(request, reply);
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

    const result = await auditService.withAuditedTenantTransaction(
      auth.tenantId,
      async (client, recordAudit) => {
        const { rows: tenantRows } = await client.query<{
          current_vault_epoch: number;
          shredded_at: Date | null;
          key_provider_kind: KeyProviderKind;
        }>(
          `SELECT current_vault_epoch, shredded_at, key_provider_kind FROM tenants WHERE id = $1 LIMIT 1`,
          [auth.tenantId],
        );

        const tenant = tenantRows[0];
        if (!tenant || tenant.shredded_at) {
          return { status: 409 as const, error: 'Tenant is shredded or unavailable' };
        }
        if (tenant.key_provider_kind === 'tenant-kms') {
          return {
            status: 409 as const,
            error:
              'Per-member Vault Key grants are not supported for tenant-kms Tenants; RecordHolders unwrap the shared KMS slot via KeyAccessService',
          };
        }
        if (body.epoch !== tenant.current_vault_epoch) {
          return {
            status: 409 as const,
            error: `Vault key epoch mismatch: expected active epoch ${tenant.current_vault_epoch}`,
          };
        }

        if (!(await callerHoldsActiveVaultKey(client, auth.sub, body.epoch!))) {
          await recordAudit({
            actorMemberId: auth.sub,
            actorRoleCapability: auth.roleCapability,
            action: 'DENIED',
            targetType: 'TenantVaultKey',
            targetId: body.targetMemberId ?? null,
            outcome: 'DENIED',
          });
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

        await recordAudit({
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
        };
      },
    );

    if (result.status !== 201) {
      return reply.code(result.status).send({ error: result.error });
    }

    return reply.code(201).send(result.grant);
  });

  app.post<{ Body: RotateVaultKeyBody }>('/keys/rotate', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'TenantVaultKey');
      return reply.code(403).send({ error: 'Only RecordHolders may rotate the Tenant Vault Key' });
    }

    const body = request.body;
    if (
      typeof body?.newEpoch !== 'number' ||
      !Number.isInteger(body.newEpoch) ||
      body.newEpoch < 2 ||
      !Array.isArray(body.rewrappedRecords)
    ) {
      return reply.code(400).send({ error: 'Invalid Vault Key rotation payload' });
    }

    const rewrappedMap = parseRewrappedRecords(body.rewrappedRecords);
    if (!rewrappedMap) {
      return reply.code(400).send({ error: 'rewrappedRecords must contain unique valid entries' });
    }

    const result = await auditService.withAuditedTenantTransaction(
      auth.tenantId,
      async (client, recordAudit) => {
        const { rows: tenantRows } = await client.query<{
          current_vault_epoch: number;
          shredded_at: Date | null;
          key_provider_kind: KeyProviderKind;
        }>(
          `SELECT current_vault_epoch, shredded_at, key_provider_kind
           FROM tenants
           WHERE id = $1
           FOR UPDATE`,
          [auth.tenantId],
        );

        const tenant = tenantRows[0];
        if (!tenant || tenant.shredded_at) {
          return { status: 409 as const, error: 'Tenant is shredded or unavailable' };
        }

        if (body.newEpoch !== tenant.current_vault_epoch + 1) {
          return {
            status: 409 as const,
            error: `Vault key rotation epoch mismatch: expected ${tenant.current_vault_epoch + 1}`,
          };
        }

        let slots: VaultEpochSlots;
        let recipientCount: number;

        if (tenant.key_provider_kind === 'tenant-kms') {
          if (typeof body.kmsWrappedVaultBundle !== 'string' || !body.kmsWrappedVaultBundle) {
            return {
              status: 400 as const,
              error: 'kmsWrappedVaultBundle is required for tenant-kms Vault Key rotation',
            };
          }

          const { rows: activeKmsSlot } = await client.query<{ id: string }>(
            `SELECT id
             FROM tenant_vault_keys
             WHERE epoch = $1
               AND is_kms_slot = true
               AND is_recovery_slot = false
               AND member_id IS NULL
             LIMIT 1`,
            [tenant.current_vault_epoch],
          );
          if (activeKmsSlot.length === 0) {
            return {
              status: 409 as const,
              error: 'Active KMS Vault Key slot not found for current epoch',
            };
          }

          slots = {
            kind: 'tenant-kms',
            kmsWrappedVaultBundle: body.kmsWrappedVaultBundle,
          };
          recipientCount = 1;
        } else {
          if (!Array.isArray(body.memberWrappedVaultBundles) || !body.recoveryWrappedVaultBundle) {
            return { status: 400 as const, error: 'Invalid Vault Key rotation payload' };
          }

          const memberBundles = new Map<string, string>();
          for (const item of body.memberWrappedVaultBundles) {
            if (!item?.memberId || !item.wrappedVaultBundle || memberBundles.has(item.memberId)) {
              return {
                status: 400 as const,
                error: 'memberWrappedVaultBundles must contain unique valid entries',
              };
            }
            memberBundles.set(item.memberId, item.wrappedVaultBundle);
          }

          if (!(await callerHoldsActiveVaultKey(client, auth.sub, tenant.current_vault_epoch))) {
            await recordAudit({
              actorMemberId: auth.sub,
              actorRoleCapability: auth.roleCapability,
              action: 'DENIED',
              targetType: 'TenantVaultKey',
              targetId: auth.tenantId,
              outcome: 'DENIED',
            });
            return {
              status: 403 as const,
              error: 'Caller must be an active RecordHolder holding the active Vault Key',
            };
          }

          const { rows: activeHolders } = await client.query<{ id: string }>(
            `SELECT m.id
             FROM members m
             JOIN roles r ON r.id = m.role_id
             JOIN tenant_vault_keys tvk ON tvk.member_id = m.id
             WHERE m.active = true
               AND r.capability = 'RecordHolder'
               AND tvk.epoch = $1
               AND tvk.is_recovery_slot = false
               AND tvk.is_kms_slot = false`,
            [tenant.current_vault_epoch],
          );

          const expectedHolderIds = new Set(activeHolders.map((h) => h.id));
          if (
            memberBundles.size !== expectedHolderIds.size ||
            [...expectedHolderIds].some((id) => !memberBundles.has(id))
          ) {
            return {
              status: 409 as const,
              error: 'Wrapped Vault Bundles must match the exact set of active RecordHolders',
            };
          }

          slots = {
            kind: 'client-asymmetric',
            memberBundles,
            recoveryWrappedVaultBundle: body.recoveryWrappedVaultBundle,
          };
          recipientCount = memberBundles.size;
        }

        const transition = await applyVaultEpochTransition(client, {
          tenantId: auth.tenantId,
          newEpoch: body.newEpoch!,
          slots,
          rewrappedMap,
        });
        if (transition.status !== 200) {
          return transition;
        }

        await recordAudit({
          actorMemberId: auth.sub,
          actorRoleCapability: auth.roleCapability,
          action: 'KEY_ROTATE',
          targetType: 'Tenant',
          targetId: auth.tenantId,
          outcome: 'ALLOWED',
        });

        return {
          status: 200 as const,
          rotation: {
            epoch: body.newEpoch,
            rotationRequired: false,
            rewrappedRecordCount: rewrappedMap.size,
            recipientCount,
          },
        };
      },
    );

    if (result.status !== 200) {
      return reply.code(result.status).send({ error: result.error });
    }

    return reply.send(result.rotation);
  });

  app.get('/keys/recovery-slot', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin' && auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'TenantVaultKey');
      return reply
        .code(403)
        .send({ error: 'Only TenantAdmins or RecordHolders may access the recovery slot' });
    }

    const result = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows: tenantRows } = await client.query<{
        current_vault_epoch: number;
        rotation_required: boolean;
        shredded_at: Date | null;
        key_provider_kind: KeyProviderKind;
      }>(
        `SELECT current_vault_epoch, rotation_required, shredded_at, key_provider_kind
         FROM tenants
         WHERE id = $1
         LIMIT 1`,
        [auth.tenantId],
      );
      const tenant = tenantRows[0];
      if (!tenant || tenant.shredded_at) {
        return { status: 409 as const, error: 'Tenant is shredded or unavailable' };
      }
      if (tenant.key_provider_kind === 'tenant-kms') {
        return {
          status: 409 as const,
          error: 'Custodian recovery slots are not supported for tenant-kms Tenants',
        };
      }

      const { rows: slotRows } = await client.query<{ wrapped_vault_bundle: string }>(
        `SELECT wrapped_vault_bundle
         FROM tenant_vault_keys
         WHERE epoch = $1
           AND is_recovery_slot = true
         LIMIT 1`,
        [tenant.current_vault_epoch],
      );
      const slot = slotRows[0];
      if (!slot) {
        return { status: 404 as const, error: 'Recovery slot not found for active epoch' };
      }

      const { rows: holderRows } = await client.query<{
        id: string;
        email: string;
        public_key: string;
      }>(
        `SELECT m.id, m.email, m.public_key
         FROM members m
         JOIN roles r ON r.id = m.role_id
         WHERE m.active = true
           AND r.capability = 'RecordHolder'
         ORDER BY m.email ASC`,
      );

      const { rows: recordRows } = await client.query<{
        id: string;
        wrapped_dek: string;
        vault_key_epoch: number;
      }>(
        `SELECT id, wrapped_dek, vault_key_epoch
         FROM health_records
         WHERE shredded_at IS NULL
           AND wrapped_dek IS NOT NULL
         ORDER BY created_at ASC`,
      );

      return {
        status: 200 as const,
        context: {
          currentEpoch: tenant.current_vault_epoch,
          rotationRequired: tenant.rotation_required,
          recoveryWrappedVaultBundle: slot.wrapped_vault_bundle,
          activeRecordHolders: holderRows.map((h) => ({
            memberId: h.id,
            email: h.email,
            publicKey: h.public_key,
          })),
          recordsToRewrap: recordRows.map((r) => ({
            id: r.id,
            wrappedDek: r.wrapped_dek,
            vaultKeyEpoch: r.vault_key_epoch,
          })),
        },
      };
    });

    if (result.status !== 200) {
      return reply.code(result.status).send({ error: result.error });
    }

    return reply.send(result.context);
  });

  app.post<{ Body: RecoverVaultKeyBody }>('/keys/recover', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin' && auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'TenantVaultKey');
      return reply
        .code(403)
        .send({ error: 'Only TenantAdmins or RecordHolders may complete Custodian recovery' });
    }

    const body = request.body;
    if (
      typeof body?.newEpoch !== 'number' ||
      !Number.isInteger(body.newEpoch) ||
      body.newEpoch < 2 ||
      !body.targetMemberId ||
      !body.targetWrappedVaultBundle ||
      !body.recoveryWrappedVaultBundle ||
      !Array.isArray(body.rewrappedRecords)
    ) {
      return reply.code(400).send({ error: 'Invalid Custodian recovery payload' });
    }

    const rewrappedMap = parseRewrappedRecords(body.rewrappedRecords);
    if (!rewrappedMap) {
      return reply.code(400).send({ error: 'rewrappedRecords must contain unique valid entries' });
    }

    const result = await auditService.withAuditedTenantTransaction(
      auth.tenantId,
      async (client, recordAudit) => {
        const { rows: tenantRows } = await client.query<{
          current_vault_epoch: number;
          shredded_at: Date | null;
          key_provider_kind: KeyProviderKind;
        }>(
          `SELECT current_vault_epoch, shredded_at, key_provider_kind
           FROM tenants
           WHERE id = $1
           FOR UPDATE`,
          [auth.tenantId],
        );

        const tenant = tenantRows[0];
        if (!tenant || tenant.shredded_at) {
          return { status: 409 as const, error: 'Tenant is shredded or unavailable' };
        }
        if (tenant.key_provider_kind === 'tenant-kms') {
          return {
            status: 409 as const,
            error: 'Custodian recovery is not supported for tenant-kms Tenants',
          };
        }

        if (body.newEpoch !== tenant.current_vault_epoch + 1) {
          return {
            status: 409 as const,
            error: `Vault key recovery epoch mismatch: expected ${tenant.current_vault_epoch + 1}`,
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
            error: 'Recovery target must be an active RecordHolder',
          };
        }

        const transition = await applyVaultEpochTransition(client, {
          tenantId: auth.tenantId,
          newEpoch: body.newEpoch!,
          slots: {
            kind: 'client-asymmetric',
            memberBundles: new Map([[target.id, body.targetWrappedVaultBundle!]]),
            recoveryWrappedVaultBundle: body.recoveryWrappedVaultBundle!,
          },
          rewrappedMap,
        });
        if (transition.status !== 200) {
          return transition;
        }

        await recordAudit({
          actorMemberId: auth.sub,
          actorRoleCapability: auth.roleCapability,
          action: 'RECOVERY',
          targetType: 'Tenant',
          targetId: auth.tenantId,
          outcome: 'ALLOWED',
        });

        return {
          status: 200 as const,
          recovery: {
            epoch: body.newEpoch,
            targetMemberId: target.id,
            rotationRequired: false,
            rewrappedRecordCount: rewrappedMap.size,
          },
        };
      },
    );

    if (result.status !== 200) {
      return reply.code(result.status).send({ error: result.error });
    }

    return reply.send(result.recovery);
  });
}
