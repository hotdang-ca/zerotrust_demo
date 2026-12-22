import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import type { AuditService } from '../audit/audit-service.js';
import type { RequestAuthenticator } from '../auth/middleware.js';
import { hashAuthKey } from '../auth/password.js';
import { withTenantTransaction } from '../db/pool.js';
import type { MemberCredentialPayload, RoleCapability } from '../types.js';

const VALID_ROLE_CAPABILITIES = new Set<RoleCapability>([
  'RecordHolder',
  'TenantAdmin',
  'TenantManager',
]);

interface CreateMemberBody extends Partial<MemberCredentialPayload> {
  roleCapability?: RoleCapability;
}

interface MemberParams {
  id: string;
}

interface AssignMemberRoleBody {
  roleCapability?: RoleCapability;
}

interface MemberRow {
  id: string;
  tenant_id: string;
  email: string;
  role_id: string;
  public_key: string;
  active: boolean;
}

interface RoleLookupRow {
  id: string;
  capability: RoleCapability;
  display_name: string;
}

interface MemberWithRoleRow extends MemberRow {
  role_capability: RoleCapability;
  role_display_name: string;
}

function toMemberDto(row: MemberWithRoleRow) {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    email: row.email,
    roleId: row.role_id,
    roleCapability: row.role_capability,
    roleDisplayName: row.role_display_name,
    publicKey: row.public_key,
    active: row.active,
  };
}

async function findRoleByCapability(
  client: import('pg').PoolClient,
  capability: RoleCapability,
): Promise<RoleLookupRow | null> {
  const { rows } = await client.query<RoleLookupRow>(
    `SELECT id, capability, display_name FROM roles WHERE capability = $1 LIMIT 1`,
    [capability],
  );
  return rows[0] ?? null;
}

async function fetchMemberForUpdate(
  client: import('pg').PoolClient,
  memberId: string,
): Promise<MemberWithRoleRow | null> {
  const { rows } = await client.query<MemberWithRoleRow>(
    `SELECT
       m.id,
       m.tenant_id,
       m.email,
       m.role_id,
       r.capability AS role_capability,
       r.display_name AS role_display_name,
       m.public_key,
       m.active
     FROM members m
     JOIN roles r ON r.id = m.role_id
     WHERE m.id = $1
     FOR UPDATE OF m`,
    [memberId],
  );
  return rows[0] ?? null;
}

async function revokeMemberVaultAccess(
  client: import('pg').PoolClient,
  recordAudit: (input: {
    actorMemberId: string | null;
    actorRoleCapability: RoleCapability | null;
    action: 'KEY_REVOKE';
    targetType: 'Member';
    targetId: string | null;
    outcome: 'ALLOWED';
  }) => Promise<unknown>,
  auth: { sub: string; tenantId: string; roleCapability: RoleCapability },
  existing: MemberWithRoleRow,
): Promise<void> {
  const { rows: deletedKeys } = await client.query<{ id: string }>(
    `DELETE FROM tenant_vault_keys
     WHERE member_id = $1
       AND is_recovery_slot = false
     RETURNING id`,
    [existing.id],
  );

  if ((existing.active && existing.role_capability === 'RecordHolder') || deletedKeys.length > 0) {
    await client.query(`UPDATE tenants SET rotation_required = true WHERE id = $1`, [
      auth.tenantId,
    ]);
    await recordAudit({
      actorMemberId: auth.sub,
      actorRoleCapability: auth.roleCapability,
      action: 'KEY_REVOKE',
      targetType: 'Member',
      targetId: existing.id,
      outcome: 'ALLOWED',
    });
  }
}

export function registerMemberRoutes(
  app: FastifyInstance,
  appPool: Pool,
  auditService: AuditService,
  authenticate: RequestAuthenticator,
): void {
  app.get('/members', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    const members = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows } = await client.query<MemberWithRoleRow>(
        `SELECT
           m.id,
           m.tenant_id,
           m.email,
           m.role_id,
           r.capability AS role_capability,
           r.display_name AS role_display_name,
           m.public_key,
           m.active
         FROM members m
         JOIN roles r ON r.id = m.role_id
         ORDER BY m.email ASC`,
      );
      return rows.map(toMemberDto);
    });

    return reply.send({ members });
  });

  app.post<{ Body: CreateMemberBody }>('/members', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin') {
      await auditService.recordDenied(auth, 'Member');
      return reply.code(403).send({ error: 'Only TenantAdmins may create Members' });
    }

    const body = request.body;
    const email = body?.email?.trim().toLowerCase();
    if (
      !email ||
      !body?.roleCapability ||
      !VALID_ROLE_CAPABILITIES.has(body.roleCapability) ||
      !body.kdfSaltBase64 ||
      !body.authKeyBase64 ||
      !body.publicKeyBase64 ||
      !body.encryptedPrivateKeyBase64 ||
      !body.privateKeyIvBase64
    ) {
      return reply.code(400).send({ error: 'Invalid Member creation payload' });
    }

    const authHash = await hashAuthKey(body.authKeyBase64);
    const memberId = randomUUID();

    const created = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const role = await findRoleByCapability(client, body.roleCapability!);
      if (!role) {
        return null;
      }

      const { rows } = await client.query<MemberRow>(
        `INSERT INTO members (
           id, tenant_id, email, auth_hash, kdf_salt,
           public_key, encrypted_private_key, private_key_iv, role_id
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, tenant_id, email, role_id, public_key, active`,
        [
          memberId,
          auth.tenantId,
          email,
          authHash,
          body.kdfSaltBase64,
          body.publicKeyBase64,
          body.encryptedPrivateKeyBase64,
          body.privateKeyIvBase64,
          role.id,
        ],
      );

      const member = rows[0]!;
      return toMemberDto({
        ...member,
        role_capability: role.capability,
        role_display_name: role.display_name,
      });
    });

    if (!created) {
      return reply.code(404).send({ error: 'Role not found' });
    }

    return reply.code(201).send(created);
  });

  app.patch<{ Params: MemberParams; Body: AssignMemberRoleBody }>(
    '/members/:id/role',
    async (request, reply) => {
      const auth = await authenticate(request, reply);
      if (!auth) return;

      if (auth.roleCapability !== 'TenantAdmin') {
        await auditService.recordDenied(auth, 'Member', request.params.id);
        return reply.code(403).send({ error: 'Only TenantAdmins may assign Member Roles' });
      }

      const roleCapability = request.body?.roleCapability;
      if (!roleCapability || !VALID_ROLE_CAPABILITIES.has(roleCapability)) {
        return reply.code(400).send({ error: 'Valid roleCapability is required' });
      }

      const updated = await auditService.withAuditedTenantTransaction(
        auth.tenantId,
        async (client, recordAudit) => {
          const role = await findRoleByCapability(client, roleCapability);
          if (!role) {
            return null;
          }

          const existing = await fetchMemberForUpdate(client, request.params.id);
          if (!existing) {
            return null;
          }

          const { rows } = await client.query<MemberRow>(
            `UPDATE members
             SET role_id = $1
             WHERE id = $2
             RETURNING id, tenant_id, email, role_id, public_key, active`,
            [role.id, request.params.id],
          );

          const member = rows[0]!;

          if (role.capability !== 'RecordHolder') {
            await revokeMemberVaultAccess(client, recordAudit, auth, existing);
          }

          return toMemberDto({
            ...member,
            role_capability: role.capability,
            role_display_name: role.display_name,
          });
        },
      );

      if (!updated) {
        return reply.code(404).send({ error: 'Member or Role not found' });
      }

      return reply.send(updated);
    },
  );

  app.post<{ Params: MemberParams }>('/members/:id/deactivate', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin') {
      await auditService.recordDenied(auth, 'Member', request.params.id);
      return reply.code(403).send({ error: 'Only TenantAdmins may deactivate Members' });
    }

    if (request.params.id === auth.sub) {
      return reply.code(409).send({ error: 'TenantAdmin cannot deactivate their own account' });
    }

    const updated = await auditService.withAuditedTenantTransaction(
      auth.tenantId,
      async (client, recordAudit) => {
        const existing = await fetchMemberForUpdate(client, request.params.id);
        if (!existing) {
          return null;
        }

        const { rows } = await client.query<MemberRow>(
          `UPDATE members
           SET active = false
           WHERE id = $1
           RETURNING id, tenant_id, email, role_id, public_key, active`,
          [request.params.id],
        );
        const member = rows[0]!;

        await revokeMemberVaultAccess(client, recordAudit, auth, existing);

        return toMemberDto({
          ...member,
          role_capability: existing.role_capability,
          role_display_name: existing.role_display_name,
        });
      },
    );

    if (!updated) {
      return reply.code(404).send({ error: 'Member not found' });
    }

    return reply.send(updated);
  });
}
