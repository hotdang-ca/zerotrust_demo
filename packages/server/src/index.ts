import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildApp } from './app.js';
import { AuditService, computeAuditEntryHash, GENESIS_AUDIT_HASH } from './audit/audit-service.js';
import { ExternalCheckpointStore } from './audit/checkpoint-store.js';
import { runMigrations } from './db/migrate.js';
import { createDbPools, getDefaultDbConfig, withTenantTransaction } from './db/pool.js';
import {
  seedDemoData,
  type DemoSeedManifest,
  type SeedDemoOptions,
  type SeededEmployee,
  type SeededMemberCredentials,
  type SeededTenantManifest,
} from './seed.js';

export {
  AuditService,
  ExternalCheckpointStore,
  GENESIS_AUDIT_HASH,
  buildApp,
  computeAuditEntryHash,
  createDbPools,
  getDefaultDbConfig,
  runMigrations,
  seedDemoData,
  withTenantTransaction,
};
export type {
  DemoSeedManifest,
  SeedDemoOptions,
  SeededEmployee,
  SeededMemberCredentials,
  SeededTenantManifest,
};
export type { AppOptions } from './app.js';
export type {
  AppendAuditInput,
  AuditAction,
  AuditEntryRecord,
  AuditOutcome,
  AuditTargetType,
  AuditVerificationResult,
} from './audit/audit-service.js';
export type {
  CheckpointPayload,
  CheckpointStoreOptions,
  SignedAuditCheckpoint,
} from './audit/checkpoint-store.js';
export type { DbConfig, DbPools } from './db/pool.js';

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const defaultCheckpointPath = resolve(currentDir, '../../../.zerotrust-data/checkpoints.ndjson');
  const port = Number.parseInt(process.env.PORT ?? '3001', 10);
  const jwtSecret = process.env.JWT_SECRET ?? 'dev-zero-trust-jwt-secret';
  const demoMode = process.env.DEMO_MODE === 'true';
  const checkpointFilePath = process.env.AUDIT_CHECKPOINT_FILE ?? defaultCheckpointPath;
  const pools = createDbPools();
  const app = buildApp({
    appPool: pools.appPool,
    adminPool: pools.adminPool,
    jwtSecret,
    checkpointFilePath,
    demoMode,
  });

  runMigrations()
    .then(() => app.listen({ port, host: '127.0.0.1' }))
    .then((address) => {
      console.log(`Zero-Trust API listening at ${address}`);
    })
    .catch((err) => {
      console.error('Failed to start server:', err);
      process.exitCode = 1;
    });
}
