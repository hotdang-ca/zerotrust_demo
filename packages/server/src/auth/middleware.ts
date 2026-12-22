import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import type { AuditService } from '../audit/audit-service.js';
import { withTenantTransaction } from '../db/pool.js';
import type { RoleCapability } from '../types.js';
import { verifyAuthToken, type AuthTokenPayload } from './jwt.js';

export type RequestAuthenticator = (
  request: FastifyRequest,
  reply: FastifyReply,
) => Promise<AuthTokenPayload | null>;

export function createAuthenticator(
  appPool: Pool,
  auditService: AuditService,
  jwtSecret: string,
): RequestAuthenticator {
  return async (request, reply) => {
    const header = request.headers.authorization;
    if (!header?.startsWith('Bearer ')) {
      void reply.code(401).send({ error: 'Missing bearer token' });
      return null;
    }
    const token = header.slice('Bearer '.length);
    const payload = verifyAuthToken(token, jwtSecret);
    if (!payload) {
      void reply.code(401).send({ error: 'Invalid or expired token' });
      return null;
    }

    const member = await withTenantTransaction(appPool, payload.tenantId, async (client) => {
      const { rows } = await client.query<{
        active: boolean;
        role_capability: RoleCapability;
      }>(
        `SELECT m.active, r.capability AS role_capability
         FROM members m
         JOIN roles r ON r.id = m.role_id
         WHERE m.id = $1
         LIMIT 1`,
        [payload.sub],
      );
      return rows[0] ?? null;
    });

    if (!member) {
      void reply.code(401).send({ error: 'Member not found' });
      return null;
    }

    const liveAuth: AuthTokenPayload = {
      ...payload,
      roleCapability: member.role_capability,
    };

    if (!member.active) {
      await auditService.recordDenied(liveAuth, 'Member', payload.sub);
      void reply.code(403).send({ error: 'Member account has been deactivated' });
      return null;
    }

    return liveAuth;
  };
}
