import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  LocalKmsBackend,
  LocalTenantIdpVerifier,
  buildKeyAccessApp,
  signTenantIdpToken,
} from '@zerotrust/kms-proxy';
import { ZeroTrustClient } from '@zerotrust/sdk';
import {
  buildApp,
  createDbPools,
  runMigrations,
  seedDemoData,
  type DbPools,
} from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

const DEMO_TENANT_IDP_SECRET = 'test-maple-tenant-idp-secret-ticket-07';
const DEMO_KMS_KEY_URI = 'local://maple-health/tenant-master-key-v1';

describe('Ticket 07: Zero-Trust Workbench vendor DB view and demo seed CLI', () => {
  let pools: DbPools;
  let demoApp: FastifyInstance;
  let demoBaseUrl: string;
  let prodApp: FastifyInstance;
  let prodBaseUrl: string;
  let kmsApp: FastifyInstance;
  let kmsBaseUrl: string;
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

    kmsApp = buildKeyAccessApp({
      backend: new LocalKmsBackend(),
      tokenVerifier: new LocalTenantIdpVerifier(DEMO_TENANT_IDP_SECRET),
      defaultKeyUri: DEMO_KMS_KEY_URI,
    });
    kmsBaseUrl = await kmsApp.listen({ port: 0, host: '127.0.0.1' });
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
    await kmsApp.close();
    await demoApp.close();
    await prodApp.close();
    await pools.close();
    rmSync(checkpointDir, { recursive: true, force: true });
  });

  it('seeds Acme Corp, Globex Corp, and Maple Health Authority (tenant-kms HYOK) with Members, Employees, encrypted HealthRecords, and writes a JSON manifest', async () => {
    const manifestPath = join(checkpointDir, 'demo-seed.json');
    const manifest = await seedDemoData({
      baseUrl: demoBaseUrl,
      adminPool: pools.adminPool,
      outputPath: manifestPath,
      kms: {
        kmsEndpoint: kmsBaseUrl,
        kmsKeyUri: DEMO_KMS_KEY_URI,
        tenantIdpSecret: DEMO_TENANT_IDP_SECRET,
      },
    });

    expect(manifest.tenants).toHaveLength(3);
    const acme = manifest.tenants.find((t) => t.name === 'Acme Corp')!;
    const globex = manifest.tenants.find((t) => t.name === 'Globex Corp')!;
    const maple = manifest.tenants.find((t) => t.name === 'Maple Health Authority')!;
    expect(acme).toBeDefined();
    expect(globex).toBeDefined();
    expect(maple).toBeDefined();

    for (const tenantSeed of [acme, globex]) {
      expect(tenantSeed.keyProviderKind).toBe('client-asymmetric');
      expect(tenantSeed.recoveryShares).toHaveLength(3);
      expect(tenantSeed.employees.length).toBeGreaterThanOrEqual(2);
      expect(tenantSeed.healthRecordIds.length).toBeGreaterThanOrEqual(2);

      const capabilities = tenantSeed.members.map((m) => m.roleCapability).sort();
      expect(capabilities).toEqual(['RecordHolder', 'TenantAdmin', 'TenantManager']);
    }

    expect(maple.keyProviderKind).toBe('tenant-kms');
    expect(maple.kmsEndpoint).toBe(kmsBaseUrl);
    expect(maple.kmsKeyUri).toBe(DEMO_KMS_KEY_URI);
    expect(maple.demoTenantIdpSecret).toBe(DEMO_TENANT_IDP_SECRET);
    expect(maple.recoveryShares).toEqual([]);
    expect(maple.employees.length).toBeGreaterThanOrEqual(2);
    expect(maple.healthRecordIds.length).toBeGreaterThanOrEqual(2);
    expect(maple.members.map((m) => m.roleCapability).sort()).toEqual([
      'RecordHolder',
      'TenantAdmin',
      'TenantManager',
    ]);

    // Verify manifest was written to disk
    const written = JSON.parse(readFileSync(manifestPath, 'utf8')) as typeof manifest;
    expect(written.tenants).toHaveLength(3);

    // Verify seeded client-asymmetric RecordHolder can log in and decrypt seeded HealthRecords
    const acmeHolderCreds = acme.members.find((m) => m.roleCapability === 'RecordHolder')!;
    const acmeHolder = await ZeroTrustClient.login(
      demoBaseUrl,
      acmeHolderCreds.email,
      acmeHolderCreds.password,
    );
    const firstRecord = await acmeHolder.getHealthRecord(acme.healthRecordIds[0]!);
    expect(firstRecord.versions.length).toBeGreaterThanOrEqual(1);
    expect(firstRecord.versions[0]!.payload.summary).toBeTruthy();

    // Verify seeded Maple Health Authority (tenant-kms) RecordHolder can decrypt via KeyAccessService
    const mapleHolderCreds = maple.members.find((m) => m.roleCapability === 'RecordHolder')!;
    const mapleHolderToken = signTenantIdpToken(
      {
        sub: mapleHolderCreds.id,
        tenantId: maple.id,
        email: mapleHolderCreds.email,
        roleCapability: 'RecordHolder',
      },
      DEMO_TENANT_IDP_SECRET,
    );
    const mapleHolder = await ZeroTrustClient.login(
      demoBaseUrl,
      mapleHolderCreds.email,
      mapleHolderCreds.password,
      { tenantIdpToken: mapleHolderToken },
    );
    const mapleRecord = await mapleHolder.getHealthRecord(maple.healthRecordIds[0]!);
    expect(mapleRecord.versions.length).toBeGreaterThanOrEqual(1);
    expect(mapleRecord.versions[0]!.payload.summary).toBeTruthy();

    const mapleVendorView = await mapleHolder.getVendorDbView();
    expect(mapleVendorView.tenant.keyProviderKind).toBe('tenant-kms');
    expect(mapleVendorView.tenantVaultKeys).toHaveLength(1);
    expect(mapleVendorView.tenantVaultKeys[0]!.isKmsSlot).toBe(true);

    // Re-seeding against the same running KeyAccessService must succeed cleanly
    const reseeded = await seedDemoData({
      baseUrl: demoBaseUrl,
      adminPool: pools.adminPool,
      kms: {
        kmsEndpoint: kmsBaseUrl,
        kmsKeyUri: DEMO_KMS_KEY_URI,
        tenantIdpSecret: DEMO_TENANT_IDP_SECRET,
      },
    });
    expect(reseeded.tenants).toHaveLength(3);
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
