import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { hashAuthKey } from '../auth/password.js';
import { withTenantTransaction } from '../db/pool.js';
import type { MemberCredentialPayload } from '../types.js';

interface OnboardTenantBody {
  tenantName: string;
  admin: MemberCredentialPayload;
  recordHolder: MemberCredentialPayload & {
    wrappedVaultBundle: string;
  };
  recoveryWrappedVaultBundle: string;
}

export function registerOnboardingRoutes(app: FastifyInstance, appPool: Pool): void {
  app.post<{ Body: OnboardTenantBody }>('/onboarding/tenant', async (request, reply) => {
    const body = request.body;
    if (
      !body?.tenantName ||
      !body.admin?.email ||
      !body.recordHolder?.email ||
      !body.recordHolder.wrappedVaultBundle ||
      !body.recoveryWrappedVaultBundle
    ) {
      return reply.code(400).send({ error: 'Invalid onboarding payload' });
    }

    const tenantId = randomUUID();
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
        `INSERT INTO tenants (id, name, current_vault_epoch, rotation_required)
         VALUES ($1, $2, 1, false)`,
        [tenantId, body.tenantName],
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

      await client.query(
        `INSERT INTO tenant_vault_keys (
           id, tenant_id, epoch, member_id, is_recovery_slot, wrapped_vault_bundle
         )
         VALUES
           ($1, $2, 1, $3, false, $4),
           ($5, $2, 1, NULL, true, $6)`,
        [
          randomUUID(),
          tenantId,
          recordHolderMemberId,
          body.recordHolder.wrappedVaultBundle,
          randomUUID(),
          body.recoveryWrappedVaultBundle,
        ],
      );

      return {
        tenant: {
          id: tenantId,
          name: body.tenantName,
          currentVaultEpoch: 1,
          rotationRequired: false,
          shreddedAt: null,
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
