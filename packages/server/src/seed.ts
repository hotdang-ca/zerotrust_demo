import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Pool } from 'pg';
import { ZeroTrustClient, type RecoveryShare, type RoleCapability } from '@zerotrust/sdk';
import { buildApp } from './app.js';
import { runMigrations } from './db/migrate.js';
import { createDbPools } from './db/pool.js';

export interface SeededMemberCredentials {
  id: string;
  email: string;
  password: string;
  roleCapability: RoleCapability;
  roleDisplayName: string;
}

export interface SeededEmployee {
  id: string;
  employeeCode: string;
  fullName: string;
}

export interface SeededTenantManifest {
  id: string;
  name: string;
  members: SeededMemberCredentials[];
  employees: SeededEmployee[];
  recoveryShares: RecoveryShare[];
  healthRecordIds: string[];
}

export interface DemoSeedManifest {
  generatedAt: string;
  tenants: SeededTenantManifest[];
}

export interface SeedDemoOptions {
  baseUrl: string;
  adminPool: Pool;
  outputPath?: string;
}

interface TenantSeedBlueprint {
  tenantName: string;
  admin: { email: string; password: string };
  recordHolder: { email: string; password: string };
  manager: { email: string; password: string };
  employees: Array<{ employeeCode: string; fullName: string }>;
  records: Array<{
    employeeIndex: number;
    initial: { summary: string; notes: string; riskLevel: 'low' | 'moderate' | 'high' };
    followUp?: { summary: string; notes: string; riskLevel: 'low' | 'moderate' | 'high' };
  }>;
}

const DEMO_BLUEPRINTS: TenantSeedBlueprint[] = [
  {
    tenantName: 'Acme Corp',
    admin: { email: 'admin@acme.test', password: 'AcmeAdmin!2026' },
    recordHolder: { email: 'counselor@acme.test', password: 'AcmeCounselor!2026' },
    manager: { email: 'manager@acme.test', password: 'AcmeManager!2026' },
    employees: [
      { employeeCode: 'ACME-101', fullName: 'Maya Lin' },
      { employeeCode: 'ACME-102', fullName: 'Devon Brooks' },
    ],
    records: [
      {
        employeeIndex: 0,
        initial: {
          summary: 'Initial burnout counseling intake',
          notes:
            'Employee reports sleep disruption during Q4 product launch. Agreed on weekly sessions and workload boundaries.',
          riskLevel: 'moderate',
        },
        followUp: {
          summary: 'Week 2 counseling follow-up',
          notes:
            'Sleep quality improved after schedule adjustment. Continuing cognitive-behavioral coping plan.',
          riskLevel: 'low',
        },
      },
      {
        employeeIndex: 1,
        initial: {
          summary: 'Stress management consultation',
          notes:
            'Confidential bereavement support intake. Referred to specialist counselor for bi-weekly check-ins.',
          riskLevel: 'moderate',
        },
      },
    ],
  },
  {
    tenantName: 'Globex Corp',
    admin: { email: 'admin@globex.test', password: 'GlobexAdmin!2026' },
    recordHolder: { email: 'counselor@globex.test', password: 'GlobexCounselor!2026' },
    manager: { email: 'manager@globex.test', password: 'GlobexManager!2026' },
    employees: [
      { employeeCode: 'GLX-201', fullName: 'Elena Rostova' },
      { employeeCode: 'GLX-202', fullName: 'Marcus Vance' },
    ],
    records: [
      {
        employeeIndex: 0,
        initial: {
          summary: 'Anxiety & relocation support intake',
          notes:
            'Adjusting to cross-country relocation. Discussed mindfulness techniques and peer support resources.',
          riskLevel: 'low',
        },
      },
      {
        employeeIndex: 1,
        initial: {
          summary: 'High-priority crisis triage',
          notes:
            'Acute work-related anxiety episode. Safety plan established with 48-hour follow-up scheduled.',
          riskLevel: 'high',
        },
      },
    ],
  },
];

export async function seedDemoData(options: SeedDemoOptions): Promise<DemoSeedManifest> {
  await options.adminPool.query(`
    TRUNCATE TABLE
      audit_entries,
      health_record_versions,
      health_records,
      tenant_vault_keys,
      employees,
      members,
      roles,
      tenants
    CASCADE
  `);

  const tenants: SeededTenantManifest[] = [];

  for (const bp of DEMO_BLUEPRINTS) {
    const onboarded = await ZeroTrustClient.onboardTenant(options.baseUrl, {
      tenantName: bp.tenantName,
      admin: bp.admin,
      recordHolder: bp.recordHolder,
    });

    const adminClient = await ZeroTrustClient.login(
      options.baseUrl,
      bp.admin.email,
      bp.admin.password,
    );
    const holderClient = await ZeroTrustClient.login(
      options.baseUrl,
      bp.recordHolder.email,
      bp.recordHolder.password,
    );

    const managerMember = await adminClient.createMember({
      email: bp.manager.email,
      password: bp.manager.password,
      roleCapability: 'TenantManager',
    });

    const employees: SeededEmployee[] = [];
    for (const empInput of bp.employees) {
      const created = await adminClient.createEmployee(empInput);
      employees.push({
        id: created.id,
        employeeCode: created.employeeCode,
        fullName: created.fullName,
      });
    }

    const healthRecordIds: string[] = [];
    for (const recSpec of bp.records) {
      const employee = employees[recSpec.employeeIndex]!;
      const created = await holderClient.createHealthRecord({
        employeeId: employee.id,
        payload: recSpec.initial,
      });
      if (recSpec.followUp) {
        await holderClient.appendHealthRecordVersion(created.id, recSpec.followUp);
      }
      healthRecordIds.push(created.id);
    }

    tenants.push({
      id: onboarded.tenant.id,
      name: onboarded.tenant.name,
      members: [
        {
          id: onboarded.recordHolder.id,
          email: bp.recordHolder.email,
          password: bp.recordHolder.password,
          roleCapability: 'RecordHolder',
          roleDisplayName: onboarded.recordHolder.roleDisplayName,
        },
        {
          id: onboarded.admin.id,
          email: bp.admin.email,
          password: bp.admin.password,
          roleCapability: 'TenantAdmin',
          roleDisplayName: onboarded.admin.roleDisplayName,
        },
        {
          id: managerMember.id,
          email: bp.manager.email,
          password: bp.manager.password,
          roleCapability: 'TenantManager',
          roleDisplayName: managerMember.roleDisplayName,
        },
      ],
      employees,
      recoveryShares: onboarded.recoveryShares,
      healthRecordIds,
    });
  }

  const manifest: DemoSeedManifest = {
    generatedAt: new Date().toISOString(),
    tenants,
  };

  if (options.outputPath) {
    mkdirSync(dirname(options.outputPath), { recursive: true });
    writeFileSync(options.outputPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  }

  return manifest;
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const defaultManifestPath = resolve(currentDir, '../../web/public/demo-seed.json');
  const defaultCheckpointPath = resolve(currentDir, '../../../.zerotrust-data/checkpoints.ndjson');
  const outputPath = process.env.SEED_OUTPUT_PATH ?? defaultManifestPath;
  const externalApiUrl = process.env.API_URL;
  const jwtSecret = process.env.JWT_SECRET ?? 'dev-zero-trust-jwt-secret';
  const checkpointFilePath = process.env.AUDIT_CHECKPOINT_FILE ?? defaultCheckpointPath;

  (async () => {
    await runMigrations();
    const pools = createDbPools();
    let app: ReturnType<typeof buildApp> | null = null;
    try {
      let baseUrl = externalApiUrl;
      if (!baseUrl) {
        // Clear prior seed checkpoints so freshly seeded AuditEntry chains match the shared checkpoint file
        rmSync(checkpointFilePath, { force: true });
        app = buildApp({
          appPool: pools.appPool,
          adminPool: pools.adminPool,
          jwtSecret,
          checkpointFilePath,
          demoMode: true,
        });
        baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
      }

      const manifest = await seedDemoData({
        baseUrl,
        adminPool: pools.adminPool,
        outputPath,
      });

      console.log(`\nSeeded ${manifest.tenants.length} Tenants (manifest: ${outputPath}):`);
      for (const tenant of manifest.tenants) {
        console.log(`\n=== ${tenant.name} (${tenant.id}) ===`);
        console.log('Members:');
        for (const m of tenant.members) {
          console.log(`  - [${m.roleCapability}] ${m.email} / ${m.password}`);
        }
        console.log('Custodian RecoveryShares (2-of-3 quorum):');
        tenant.recoveryShares.forEach((share, idx) => {
          console.log(`  - Custodian ${idx + 1}: ${share}`);
        });
        console.log(
          `Employees: ${tenant.employees.length}, Encrypted HealthRecords: ${tenant.healthRecordIds.length}`,
        );
      }
      console.log('');
    } finally {
      if (app) {
        await app.close();
      }
      await pools.close();
    }
  })().catch((err) => {
    console.error('Demo seed failed:', err);
    process.exitCode = 1;
  });
}
