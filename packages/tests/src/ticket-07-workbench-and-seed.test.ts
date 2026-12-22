import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { ZeroTrustClient } from '@zerotrust/sdk';
import {
  buildApp,
  createDbPools,
  runMigrations,
  seedDemoData,
  type DbPools,
} from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

describe('Ticket 07: Zero-Trust Workbench vendor DB view and demo seed CLI', () => {
  let pools: DbPools;
  let demoApp: FastifyInstance;
  let demoBaseUrl: string;
  let prodApp: FastifyInstance;
  let prodBaseUrl: string;
  let checkpointDir: string;

  beforeAll(async () => {
    await runMigrations();
    pools = createDbPools();
    checkpointDir = mkdtempSync(join(tmpdir(), 'zerotrust-ticket-07-'));

    demoApp = buildApp({
      appPool: pools.appPool,
      adminPool: pools.adminPool,
      jwtSecret: 'test-jwt-secret-for-ticket-07',
      checkpointFilePath: join(checkpointDir, 'demo-checkpoints.ndjson'),
      demoMode: true,
    });
    demoBaseUrl = await demoApp.listen({ port: 0, host: '127.0.0.1' });

    prodApp = buildApp({
      appPool: pools.appPool,
      adminPool: pools.adminPool,
      jwtSecret: 'test-jwt-secret-for-ticket-07',
      checkpointFilePath: join(checkpointDir, 'prod-checkpoints.ndjson'),
      demoMode: false,
    });
    prodBaseUrl = await prodApp.listen({ port: 0, host: '127.0.0.1' });
  });

  beforeEach(async () => {
    await pools.adminPool.query(`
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
  });

  afterAll(async () => {
    await demoApp.close();
    await prodApp.close();
    await pools.close();
    rmSync(checkpointDir, { recursive: true, force: true });
  });

  it('seeds Acme Corp and Globex Corp with Members (RecordHolder, TenantAdmin, TenantManager), Employees, 3 Custodian RecoveryShares, and encrypted HealthRecords, and writes a JSON manifest', async () => {
    const manifestPath = join(checkpointDir, 'demo-seed.json');
    const manifest = await seedDemoData({
      baseUrl: demoBaseUrl,
      adminPool: pools.adminPool,
      outputPath: manifestPath,
    });

    expect(manifest.tenants).toHaveLength(2);
    const acme = manifest.tenants.find((t) => t.name === 'Acme Corp')!;
    const globex = manifest.tenants.find((t) => t.name === 'Globex Corp')!;
    expect(acme).toBeDefined();
    expect(globex).toBeDefined();

    for (const tenantSeed of [acme, globex]) {
      expect(tenantSeed.recoveryShares).toHaveLength(3);
      expect(tenantSeed.employees.length).toBeGreaterThanOrEqual(2);
      expect(tenantSeed.healthRecordIds.length).toBeGreaterThanOrEqual(2);

      const capabilities = tenantSeed.members.map((m) => m.roleCapability).sort();
      expect(capabilities).toEqual(['RecordHolder', 'TenantAdmin', 'TenantManager']);
    }

    // Verify manifest was written to disk
    const written = JSON.parse(readFileSync(manifestPath, 'utf8')) as typeof manifest;
    expect(written.tenants).toHaveLength(2);

    // Verify seeded RecordHolder can log in and decrypt seeded HealthRecords
    const acmeHolderCreds = acme.members.find((m) => m.roleCapability === 'RecordHolder')!;
    const acmeHolder = await ZeroTrustClient.login(
      demoBaseUrl,
      acmeHolderCreds.email,
      acmeHolderCreds.password,
    );
    const firstRecord = await acmeHolder.getHealthRecord(acme.healthRecordIds[0]!);
    expect(firstRecord.versions.length).toBeGreaterThanOrEqual(1);
    expect(firstRecord.versions[0]!.payload.summary).toBeTruthy();
  });

  it('exposes GET /demo/vendor-db-view only when DEMO_MODE=true, returns tenant-scoped raw ciphertext/IV/wrapped DEKs/opaque blind indexes, and denies TenantManager with 403 + DENIED', async () => {
    const manifest = await seedDemoData({
      baseUrl: demoBaseUrl,
      adminPool: pools.adminPool,
    });
    const acme = manifest.tenants.find((t) => t.name === 'Acme Corp')!;
    const globex = manifest.tenants.find((t) => t.name === 'Globex Corp')!;

    const acmeAdminCreds = acme.members.find((m) => m.roleCapability === 'TenantAdmin')!;
    const acmeHolderCreds = acme.members.find((m) => m.roleCapability === 'RecordHolder')!;
    const acmeManagerCreds = acme.members.find((m) => m.roleCapability === 'TenantManager')!;

    const acmeAdmin = await ZeroTrustClient.login(
      demoBaseUrl,
      acmeAdminCreds.email,
      acmeAdminCreds.password,
    );
    const acmeHolder = await ZeroTrustClient.login(
      demoBaseUrl,
      acmeHolderCreds.email,
      acmeHolderCreds.password,
    );
    const acmeManager = await ZeroTrustClient.login(
      demoBaseUrl,
      acmeManagerCreds.email,
      acmeManagerCreds.password,
    );

    // Disabled when DEMO_MODE=false (404)
    const prodHolder = await ZeroTrustClient.login(
      prodBaseUrl,
      acmeHolderCreds.email,
      acmeHolderCreds.password,
    );
    await expect(prodHolder.getVendorDbView()).rejects.toMatchObject({ status: 404 });

    // TenantManager is rejected with 403 + DENIED
    await expect(acmeManager.getVendorDbView()).rejects.toMatchObject({ status: 403 });

    // TenantAdmin and RecordHolder can inspect their own Tenant's raw DB rows
    const adminView = await acmeAdmin.getVendorDbView();
    const holderView = await acmeHolder.getVendorDbView();
    expect(adminView.tenant.id).toBe(acme.id);
    expect(holderView.tenant.id).toBe(acme.id);

    expect(adminView.healthRecords.length).toBe(acme.healthRecordIds.length);
    expect(adminView.healthRecordVersions.length).toBeGreaterThanOrEqual(
      acme.healthRecordIds.length,
    );
    expect(adminView.tenantVaultKeys.length).toBeGreaterThanOrEqual(2); // RecordHolder + recovery slot

    // Strictly scoped to Acme (zero Globex records)
    expect(adminView.healthRecords.some((r) => globex.healthRecordIds.includes(r.id))).toBe(false);

    // Verify raw ciphertext / IV / wrapped DEK / opaque blind index exist and zero plaintext leaks
    const decrypted = await acmeHolder.getHealthRecord(acme.healthRecordIds[0]!);
    const serializedView = JSON.stringify(adminView);
    expect(serializedView).not.toContain(decrypted.versions[0]!.payload.summary);
    expect(serializedView).not.toContain(decrypted.versions[0]!.payload.notes);
    expect(serializedView).not.toContain(acme.employees[0]!.fullName);
    expect(serializedView).not.toContain(acme.employees[0]!.employeeCode);
    expect(serializedView).not.toContain(acmeHolderCreds.password);

    for (const version of adminView.healthRecordVersions) {
      expect(version.ciphertext.length).toBeGreaterThan(20);
      expect(version.iv.length).toBeGreaterThan(10);
    }
    for (const rec of adminView.healthRecords) {
      expect(rec.employeeBlindIndex).toMatch(/^[0-9a-f]{64}$/);
      expect(rec.wrappedDek).toBeTruthy();
    }

    // Verify audit chain remains valid (including the DENIED entry for TenantManager)
    const { entries } = await acmeAdmin.listAuditEntries();
    expect(
      entries.some(
        (e) => e.action === 'DENIED' && e.actorMemberId === acmeManager.session.member.id,
      ),
    ).toBe(true);
    const verification = await acmeAdmin.verifyAuditChain();
    expect(verification.valid).toBe(true);
  });
});
