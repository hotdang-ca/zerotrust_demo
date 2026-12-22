import cors from '@fastify/cors';
import Fastify, { type FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { registerAuthRoutes } from './routes/auth.js';
import { registerEmployeeRoutes } from './routes/employees.js';
import { registerHealthRecordRoutes } from './routes/health-records.js';
import { registerKeyRoutes } from './routes/keys.js';
import { registerMemberRoutes } from './routes/members.js';
import { registerOnboardingRoutes } from './routes/onboarding.js';
import { registerRoleRoutes } from './routes/roles.js';

export interface AppOptions {
  appPool: Pool;
  jwtSecret: string;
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

  app.get('/health', async () => ({ ok: true }));

  registerOnboardingRoutes(app, appPool);
  registerAuthRoutes(app, appPool, jwtSecret);
  registerKeyRoutes(app, appPool, jwtSecret);
  registerRoleRoutes(app, appPool, jwtSecret);
  registerMemberRoutes(app, appPool, jwtSecret);
  registerEmployeeRoutes(app, appPool, jwtSecret);
  registerHealthRecordRoutes(app, appPool, jwtSecret);

  return app;
}
