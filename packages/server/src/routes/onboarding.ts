import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { hashAuthKey } from '../auth/password.js';
import { withTenantTransaction } from '../db/pool.js';
import type { KeyProviderKind, MemberCredentialPayload } from '../types.js';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface OnboardTenantBody {
  tenantId?: string;
  tenantName: string;
  keyProviderKind?: KeyProviderKind;
  kmsEndpoint?: string;
  kmsKeyUri?: string;
  kmsWrappedVaultBundle?: string;
  admin: MemberCredentialPayload;
  recordHolder: MemberCredentialPayload & {
    wrappedVaultBundle?: string;
  };
  recoveryWrappedVaultBundle?: string;
}

export function registerOnboardingRoutes(app: FastifyInstance, appPool: Pool): void {
  app.post<{ Body: OnboardTenantBody }>('/onboarding/tenant', async (request, reply) => {
    const body = request.body;
    const keyProviderKind: KeyProviderKind = body?.keyProviderKind ?? 'client-asymmetric';

    if (
      !body?.tenantName ||
      !body.admin?.email ||
      !body.recordHolder?.email ||
      (keyProviderKind !== 'client-asymmetric' && keyProviderKind !== 'tenant-kms')
    ) {
      return reply.code(400).send({ error: 'Invalid onboarding payload' });
    }

    if (body.tenantId !== undefined && !UUID_REGEX.test(body.tenantId)) {
      return reply.code(400).send({ error: 'tenantId must be a valid UUID' });
    }

    if (keyProviderKind === 'tenant-kms') {
      if (
        !body.kmsEndpoint?.trim() ||
        !body.kmsKeyUri?.trim() ||
        !body.kmsWrappedVaultBundle ||
        body.recoveryWrappedVaultBundle
      ) {
        return reply.code(400).send({
          error:
            'tenant-kms onboarding requires kmsEndpoint, kmsKeyUri, and kmsWrappedVaultBundle without Custodian recoveryWrappedVaultBundle',
        });
      }
    } else if (!body.recordHolder.wrappedVaultBundle || !body.recoveryWrappedVaultBundle) {
      return reply.code(400).send({ error: 'Invalid onboarding payload' });
    }

    const tenantId = body.tenantId ?? randomUUID();
    const kmsEndpoint = keyProviderKind === 'tenant-kms' ? body.kmsEndpoint!.trim() : null;
    const kmsKeyUri = keyProviderKind === 'tenant-kms' ? body.kmsKeyUri!.trim() : null;
    const recordHolderRoleId = randomUUID();
    const tenantAdminRoleId = randomUUID();
    const tenantManagerRoleId = randomUUID();
    const adminMemberId = randomUUID();
    const recordHolderMemberId = randomUUID();

    const [adminAuthHash, recordHolderAuthHash] = await Promise.all([
      hashAuthKey(body.admin.authKeyBase64),
      hashAuthKey(body.recordHolder.authKeyBase64),
    ]);

    const result = await withTenantTransaction(appPool, tenantId, async (client) => {
      await client.query(
        `INSERT INTO tenants (
           id, name, current_vault_epoch, rotation_required,
           key_provider_kind, kms_endpoint, kms_key_uri
         )
         VALUES ($1, $2, 1, false, $3, $4, $5)`,
        [tenantId, body.tenantName, keyProviderKind, kmsEndpoint, kmsKeyUri],
      );

      await client.query(
        `INSERT INTO roles (id, tenant_id, capability, display_name)
         VALUES
           ($1, $4, 'RecordHolder', 'RecordHolder'),
           ($2, $4, 'TenantAdmin', 'TenantAdmin'),
           ($3, $4, 'TenantManager', 'TenantManager')`,
        [recordHolderRoleId, tenantAdminRoleId, tenantManagerRoleId, tenantId],
      );

      await client.query(
        `INSERT INTO members (
           id, tenant_id, email, auth_hash, kdf_salt,
           public_key, encrypted_private_key, private_key_iv, role_id
         )
         VALUES
           ($1, $15, lower($2), $3, $4, $5, $6, $7, $8),
           ($9, $15, lower($10), $11, $12, $13, $14, $16, $17)`,
        [
          adminMemberId,
          body.admin.email,
          adminAuthHash,
          body.admin.kdfSaltBase64,
          body.admin.publicKeyBase64,
          body.admin.encryptedPrivateKeyBase64,
          body.admin.privateKeyIvBase64,
          tenantAdminRoleId,
          recordHolderMemberId,
          body.recordHolder.email,
          recordHolderAuthHash,
          body.recordHolder.kdfSaltBase64,
          body.recordHolder.publicKeyBase64,
          body.recordHolder.encryptedPrivateKeyBase64,
          tenantId,
          body.recordHolder.privateKeyIvBase64,
          recordHolderRoleId,
        ],
      );

      if (keyProviderKind === 'tenant-kms') {
        await client.query(
          `INSERT INTO tenant_vault_keys (
             id, tenant_id, epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle
           )
           VALUES ($1, $2, 1, NULL, false, true, $3)`,
          [randomUUID(), tenantId, body.kmsWrappedVaultBundle!],
        );
      } else {
        await client.query(
          `INSERT INTO tenant_vault_keys (
             id, tenant_id, epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle
           )
           VALUES
             ($1, $2, 1, $3, false, false, $4),
             ($5, $2, 1, NULL, true, false, $6)`,
          [
            randomUUID(),
            tenantId,
            recordHolderMemberId,
            body.recordHolder.wrappedVaultBundle!,
            randomUUID(),
            body.recoveryWrappedVaultBundle!,
          ],
        );
      }

      return {
        tenant: {
          id: tenantId,
          name: body.tenantName,
          currentVaultEpoch: 1,
          rotationRequired: false,
          shreddedAt: null,
          keyProviderKind,
          kmsEndpoint,
          kmsKeyUri,
        },
        roles: [
          {
            id: recordHolderRoleId,
            capability: 'RecordHolder' as const,
            displayName: 'RecordHolder',
          },
          { id: tenantAdminRoleId, capability: 'TenantAdmin' as const, displayName: 'TenantAdmin' },
          {
            id: tenantManagerRoleId,
            capability: 'TenantManager' as const,
            displayName: 'TenantManager',
          },
        ],
        admin: {
          id: adminMemberId,
          tenantId,
          email: body.admin.email.toLowerCase(),
          roleId: tenantAdminRoleId,
          roleCapability: 'TenantAdmin' as const,
          roleDisplayName: 'TenantAdmin',
          publicKey: body.admin.publicKeyBase64,
          active: true,
        },
        recordHolder: {
          id: recordHolderMemberId,
          tenantId,
          email: body.recordHolder.email.toLowerCase(),
          roleId: recordHolderRoleId,
          roleCapability: 'RecordHolder' as const,
          roleDisplayName: 'RecordHolder',
          publicKey: body.recordHolder.publicKeyBase64,
          active: true,
        },
      };
    });

    return reply.code(201).send(result);
  });
}
