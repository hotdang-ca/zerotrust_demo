import type { FastifyInstance } from 'fastify';
import type { AuditService } from '../audit/audit-service.js';
import type { RequestAuthenticator } from '../auth/middleware.js';

export function registerAuditRoutes(
  app: FastifyInstance,
  auditService: AuditService,
  authenticate: RequestAuthenticator,
): void {
  app.get('/audit', async (request, reply) => {
    const auth = await authenticate(request, reply);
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
    const auth = await authenticate(request, reply);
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
