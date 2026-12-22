import type { FastifyInstance } from 'fastify';
import type { AuditService } from '../audit/audit-service.js';
import { authenticateRequest } from '../auth/middleware.js';

export function registerAuditRoutes(
  app: FastifyInstance,
  auditService: AuditService,
  jwtSecret: string,
): void {
  app.get('/audit', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin' && auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'AuditEntry');
      return reply
        .code(403)
        .send({ error: 'Only TenantAdmins and RecordHolders may view AuditEntries' });
    }

    const result = await auditService.listEntries(auth.tenantId);
    return reply.send(result);
  });

  app.get('/audit/verify', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin' && auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'AuditEntry');
      return reply
        .code(403)
        .send({ error: 'Only TenantAdmins and RecordHolders may verify AuditEntries' });
    }

    const verification = await auditService.verifyTenantChain(auth.tenantId);
    return reply.send(verification);
  });
}
