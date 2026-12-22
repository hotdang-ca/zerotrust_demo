import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import cors from '@fastify/cors';
import Fastify, { type FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { AuditService } from './audit/audit-service.js';
import { ExternalCheckpointStore } from './audit/checkpoint-store.js';
import { createAuthenticator } from './auth/middleware.js';
import { registerAuditRoutes } from './routes/audit.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerDemoRoutes } from './routes/demo.js';
import { registerEmployeeRoutes } from './routes/employees.js';
import { registerHealthRecordRoutes } from './routes/health-records.js';
import { registerKeyRoutes } from './routes/keys.js';
import { registerMemberRoutes } from './routes/members.js';
import { registerOnboardingRoutes } from './routes/onboarding.js';
import { registerRoleRoutes } from './routes/roles.js';
import { registerTenantRoutes } from './routes/tenant.js';

export interface AppOptions {
  appPool: Pool;
  adminPool?: Pool;
  jwtSecret: string;
  checkpointFilePath?: string;
  checkpointStore?: ExternalCheckpointStore;
  demoMode?: boolean;
}

export function buildApp(options: AppOptions): FastifyInstance {
  const app = Fastify({ logger: false });
  void app.register(cors, { origin: true });

  app.setErrorHandler((err, _request, reply) => {
    if (typeof err === 'object' && err !== null && 'code' in err && err.code === '23505') {
      return reply.code(409).send({ error: 'Resource already exists' });
    }
    return reply.code(500).send({ error: 'Internal Server Error' });
  });

  const { appPool, jwtSecret } = options;
  const checkpointStore =
    options.checkpointStore ??
    new ExternalCheckpointStore({
      filePath:
        options.checkpointFilePath ??
        join(tmpdir(), `zerotrust-checkpoints-${randomUUID()}.ndjson`),
    });
  const auditService = new AuditService(appPool, checkpointStore);
  const authenticate = createAuthenticator(appPool, auditService, jwtSecret);

  app.get('/health', async () => ({ ok: true }));

  registerOnboardingRoutes(app, appPool);
  registerAuthRoutes(app, appPool, jwtSecret);
  registerKeyRoutes(app, appPool, auditService, authenticate);
  registerRoleRoutes(app, appPool, auditService, authenticate);
  registerMemberRoutes(app, appPool, auditService, authenticate);
  registerEmployeeRoutes(app, appPool, auditService, authenticate);
  registerHealthRecordRoutes(app, auditService, authenticate);
  registerTenantRoutes(app, auditService, authenticate);
  registerAuditRoutes(app, auditService, authenticate);

  if (options.demoMode === true && options.adminPool) {
    registerDemoRoutes(app, options.adminPool, auditService, authenticate);
  }

  return app;
}
