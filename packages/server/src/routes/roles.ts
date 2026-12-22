import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import type { AuditService } from '../audit/audit-service.js';
import { authenticateRequest } from '../auth/middleware.js';
import { withTenantTransaction } from '../db/pool.js';
import type { RoleCapability } from '../types.js';

interface RoleParams {
  id: string;
}

interface RenameRoleBody {
  displayName?: string;
}

interface RoleRow {
  id: string;
  capability: RoleCapability;
  display_name: string;
}

function toRoleDto(row: RoleRow) {
  return {
    id: row.id,
    capability: row.capability,
    displayName: row.display_name,
  };
}

export function registerRoleRoutes(
  app: FastifyInstance,
  appPool: Pool,
  auditService: AuditService,
  jwtSecret: string,
): void {
  app.get('/roles', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    const roles = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows } = await client.query<RoleRow>(
        `SELECT id, capability, display_name
         FROM roles
         ORDER BY capability ASC`,
      );
      return rows.map(toRoleDto);
    });

    return reply.send({ roles });
  });

  app.patch<{ Params: RoleParams; Body: RenameRoleBody }>('/roles/:id', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin') {
      await auditService.recordDenied(auth, 'Role', request.params.id);
      return reply.code(403).send({ error: 'Only TenantAdmins may customize Role display names' });
    }

    const displayName = request.body?.displayName?.trim();
    if (!displayName) {
      return reply.code(400).send({ error: 'displayName is required' });
    }

    const updated = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows } = await client.query<RoleRow>(
        `UPDATE roles
         SET display_name = $1
         WHERE id = $2
         RETURNING id, capability, display_name`,
        [displayName, request.params.id],
      );
      return rows[0] ? toRoleDto(rows[0]) : null;
    });

    if (!updated) {
      return reply.code(404).send({ error: 'Role not found' });
    }

    return reply.send(updated);
  });
}
