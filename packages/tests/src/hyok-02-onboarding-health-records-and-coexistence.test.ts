import { randomUUID } from 'node:crypto';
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
  withTenantTransaction,
  type DbPools,
} from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

const VENDOR_JWT_SECRET = 'vendor-jwt-secret-hyok-02-distinct';
const TENANT_IDP_SECRET = 'maple-health-idp-secret-hyok-02-distinct';
const MAPLE_KEY_URI = 'local://maple-health/tenant-master-key-v1';

describe('HYOK Ticket 02: tenant-kms onboarding, HealthRecord lifecycle, and coexistence', () => {
  let pools: DbPools;
  let vendorApp: FastifyInstance;
  let vendorBaseUrl: string;
  let kmsApp: FastifyInstance;
  let kmsBaseUrl: string;

  beforeAll(async () => {
    await runMigrations();
    pools = createDbPools();
    vendorApp = buildApp({
      appPool: pools.appPool,
      adminPool: pools.adminPool,
      jwtSecret: VENDOR_JWT_SECRET,
      demoMode: true,
    });
    vendorBaseUrl = await vendorApp.listen({ port: 0, host: '127.0.0.1' });

    kmsApp = buildKeyAccessApp({
      backend: new LocalKmsBackend(),
      tokenVerifier: new LocalTenantIdpVerifier(TENANT_IDP_SECRET),
      defaultKeyUri: MAPLE_KEY_URI,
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
    await vendorApp.close();
    await pools.close();
  });

  async function onboardMapleHyokTenant(recordHolderEmail = 'clinician@maplehealth.ca') {
    const mapleTenantId = randomUUID();
    const mapleKeyUri = `local://maple-health/${mapleTenantId}/tenant-master-key-v1`;
    const onboardingToken = signTenantIdpToken(
      {
        sub: 'maple-onboarding-rh',
        tenantId: mapleTenantId,
        email: recordHolderEmail,
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );

    const onboarded = await ZeroTrustClient.onboardTenant(vendorBaseUrl, {
      tenantId: mapleTenantId,
      tenantName: 'Maple Health Authority',
      keyProviderKind: 'tenant-kms',
      kms: {
        kmsEndpoint: kmsBaseUrl,
        kmsKeyUri: mapleKeyUri,
        tenantIdpToken: onboardingToken,
      },
      admin: { email: 'admin@maplehealth.ca', password: 'MapleAdminPassword!1' },
      recordHolder: { email: recordHolderEmail, password: 'MapleClinicianPassword!1' },
    });

    return { mapleTenantId, mapleKeyUri, onboardingToken, onboarded };
  }

  it('onboards a tenant-kms Tenant via KeyAccessService with a single is_kms_slot row, zero RecoveryShares, and enforces mutually exclusive vault key slot constraints', async () => {
    const { mapleTenantId, mapleKeyUri, onboardingToken, onboarded } =
      await onboardMapleHyokTenant();

    expect(onboarded.tenant.id).toBe(mapleTenantId);
    expect(onboarded.tenant.keyProviderKind).toBe('tenant-kms');
    expect(onboarded.tenant.kmsEndpoint).toBe(kmsBaseUrl);
    expect(onboarded.tenant.kmsKeyUri).toBe(mapleKeyUri);
    expect(onboarded.recoveryShares).toEqual([]);

    const { rows: tenantRows } = await pools.adminPool.query<{
      key_provider_kind: string;
      kms_endpoint: string | null;
      kms_key_uri: string | null;
    }>(
      `SELECT key_provider_kind, kms_endpoint, kms_key_uri
       FROM tenants
       WHERE id = $1`,
      [mapleTenantId],
    );
    expect(tenantRows).toEqual([
      {
        key_provider_kind: 'tenant-kms',
        kms_endpoint: kmsBaseUrl,
        kms_key_uri: mapleKeyUri,
      },
    ]);

    const { rows: vaultKeyRows } = await pools.adminPool.query<{
      epoch: number;
      member_id: string | null;
      is_recovery_slot: boolean;
      is_kms_slot: boolean;
      wrapped_vault_bundle: string;
    }>(
      `SELECT epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle
       FROM tenant_vault_keys
       WHERE tenant_id = $1`,
      [mapleTenantId],
    );
    expect(vaultKeyRows).toHaveLength(1);
    expect(vaultKeyRows[0]).toMatchObject({
      epoch: 1,
      member_id: null,
      is_recovery_slot: false,
      is_kms_slot: true,
    });
    expect(vaultKeyRows[0]!.wrapped_vault_bundle).not.toContain(
      onboarded.vaultBundle.vaultKeyBase64,
    );
    expect(vaultKeyRows[0]!.wrapped_vault_bundle).not.toContain(
      onboarded.vaultBundle.blindIndexKeyBase64,
    );
    expect(vaultKeyRows[0]!.wrapped_vault_bundle).not.toContain(onboardingToken);

    // Verify mutually exclusive slot constraints on tenant_vault_keys
    await expect(
      pools.adminPool.query(
        `INSERT INTO tenant_vault_keys (id, tenant_id, epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle)
         VALUES ($1, $2, 1, $3, false, true, '{}')`,
        [randomUUID(), mapleTenantId, onboarded.recordHolder.id],
      ),
    ).rejects.toThrow();

    await expect(
      pools.adminPool.query(
        `INSERT INTO tenant_vault_keys (id, tenant_id, epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle)
         VALUES ($1, $2, 1, NULL, true, true, '{}')`,
        [randomUUID(), mapleTenantId],
      ),
    ).rejects.toThrow();

    await expect(
      pools.adminPool.query(
        `INSERT INTO tenant_vault_keys (id, tenant_id, epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle)
         VALUES ($1, $2, 1, NULL, false, false, '{}')`,
        [randomUUID(), mapleTenantId],
      ),
    ).rejects.toThrow();
  });

  it('allows newly provisioned RecordHolders to immediately unwrap via KeyAccessService, run full HealthRecord lifecycle, and returns 409 Conflict on grant/recovery endpoints', async () => {
    const { mapleTenantId, onboarded } = await onboardMapleHyokTenant('clinician1@maplehealth.ca');

    const admin = await ZeroTrustClient.login(
      vendorBaseUrl,
      'admin@maplehealth.ca',
      'MapleAdminPassword!1',
    );
    const employee = await admin.createEmployee({
      employeeCode: 'MAPLE-001',
      fullName: 'Claire Tremblay',
    });

    // Provision a brand-new RecordHolder WITHOUT any existing RecordHolder granting a personal wrapped key
    const newHolder = await admin.createMember({
      email: 'clinician2@maplehealth.ca',
      password: 'MapleClinicianPassword!2',
      roleCapability: 'RecordHolder',
    });

    const newHolderIdpToken = signTenantIdpToken(
      {
        sub: newHolder.id,
        tenantId: mapleTenantId,
        email: newHolder.email,
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );

    const clinician2 = await ZeroTrustClient.login(
      vendorBaseUrl,
      newHolder.email,
      'MapleClinicianPassword!2',
      { tenantIdpToken: newHolderIdpToken },
    );

    // Immediately create, version, blind-search, decrypt, and per-record crypto-shred HealthRecords
    const created = await clinician2.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Maple intake assessment',
        notes: 'Initial workplace stress evaluation in Montreal clinic.',
        riskLevel: 'low',
      },
    });
    expect(created.vaultKeyEpoch).toBe(1);
    expect(created.versions).toHaveLength(1);
    expect(created.versions[0]!.payload.summary).toBe('Maple intake assessment');

    const updated = await clinician2.appendHealthRecordVersion(created.id, {
      summary: 'Maple follow-up session',
      notes: 'Employee reports improved sleep after two weeks.',
      riskLevel: 'low',
    });
    expect(updated.versions).toHaveLength(2);
    expect(updated.versions[1]!.versionNumber).toBe(2);
    expect(updated.versions[1]!.payload.summary).toBe('Maple follow-up session');

    const found = await clinician2.searchHealthRecordsByEmployee(employee.id);
    expect(found).toHaveLength(1);
    expect(found[0]!.id).toBe(created.id);
    expect(found[0]!.versions).toHaveLength(2);

    const fetched = await clinician2.getHealthRecord(created.id);
    expect(fetched.versions.map((v) => v.payload.summary)).toEqual([
      'Maple intake assessment',
      'Maple follow-up session',
    ]);

    const shredded = await clinician2.shredHealthRecord(created.id);
    expect(shredded.id).toBe(created.id);
    expect(shredded.shreddedAt).toBeTruthy();

    expect(await clinician2.searchHealthRecordsByEmployee(employee.id)).toEqual([]);
    await expect(clinician2.getHealthRecord(created.id)).rejects.toThrow(/crypto-shredded/i);

    // POST /keys/grant, GET /keys/recovery-slot, and POST /keys/recover must return 409 Conflict
    const grantRes = await fetch(`${vendorBaseUrl}/keys/grant`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${clinician2.session.token}`,
      },
      body: JSON.stringify({
        targetMemberId: onboarded.recordHolder.id,
        epoch: 1,
        wrappedVaultBundle: '{"v":1}',
      }),
    });
    expect(grantRes.status).toBe(409);

    await expect(admin.getRecoverySlot()).rejects.toMatchObject({ status: 409 });

    const recoverRes = await fetch(`${vendorBaseUrl}/keys/recover`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${admin.session.token}`,
      },
      body: JSON.stringify({
        newEpoch: 2,
        targetMemberId: newHolder.id,
        targetWrappedVaultBundle: '{"v":1}',
        recoveryWrappedVaultBundle: '{"v":1}',
        rewrappedRecords: [],
      }),
    });
    expect(recoverRes.status).toBe(409);
  });

  it('HYOK Coexistence & Vendor Breach Proof: tenant-kms and client-asymmetric Tenants coexist under RLS with separation of duties and zero plaintext/key/credential leakage', async () => {
    const {
      mapleTenantId,
      mapleKeyUri,
      onboardingToken: mapleOnboardingToken,
      onboarded: mapleOnboarded,
    } = await onboardMapleHyokTenant();

    const acmeOnboarded = await ZeroTrustClient.onboardTenant(vendorBaseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician@acme.test', password: 'AcmeClinicianPassword!1' },
    });

    expect(mapleOnboarded.tenant.keyProviderKind).toBe('tenant-kms');
    expect(mapleOnboarded.recoveryShares).toHaveLength(0);
    expect(acmeOnboarded.tenant.keyProviderKind).toBe('client-asymmetric');
    expect(acmeOnboarded.recoveryShares).toHaveLength(3);

    const mapleRhToken = signTenantIdpToken(
      {
        sub: mapleOnboarded.recordHolder.id,
        tenantId: mapleTenantId,
        email: mapleOnboarded.recordHolder.email,
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );

    const [mapleAdmin, mapleClinician, acmeAdmin, acmeClinician] = await Promise.all([
      ZeroTrustClient.login(vendorBaseUrl, 'admin@maplehealth.ca', 'MapleAdminPassword!1'),
      ZeroTrustClient.login(vendorBaseUrl, 'clinician@maplehealth.ca', 'MapleClinicianPassword!1', {
        tenantIdpToken: mapleRhToken,
      }),
      ZeroTrustClient.login(vendorBaseUrl, 'admin@acme.test', 'AcmeAdminPassword!1'),
      ZeroTrustClient.login(vendorBaseUrl, 'clinician@acme.test', 'AcmeClinicianPassword!1'),
    ]);

    const mapleManagerMember = await mapleAdmin.createMember({
      email: 'manager@maplehealth.ca',
      password: 'MapleManagerPassword!1',
      roleCapability: 'TenantManager',
    });
    const mapleManager = await ZeroTrustClient.login(
      vendorBaseUrl,
      mapleManagerMember.email,
      'MapleManagerPassword!1',
    );

    const [mapleEmployee, acmeEmployee] = await Promise.all([
      mapleAdmin.createEmployee({ employeeCode: 'M-100', fullName: 'Jean-Luc Picard' }),
      acmeAdmin.createEmployee({ employeeCode: 'A-100', fullName: 'Alice Rivera' }),
    ]);

    const mapleCanary = 'MAPLE_CANARY_BURNOUT_DIAGNOSIS_991';
    const acmeCanary = 'ACME_CANARY_ANXIETY_NOTES_772';

    const mapleRecord = await mapleClinician.createHealthRecord({
      employeeId: mapleEmployee.id,
      payload: {
        summary: 'Maple confidential intake',
        notes: mapleCanary,
        riskLevel: 'moderate',
      },
    });
    const acmeRecord = await acmeClinician.createHealthRecord({
      employeeId: acmeEmployee.id,
      payload: {
        summary: 'Acme confidential intake',
        notes: acmeCanary,
        riskLevel: 'low',
      },
    });

    // Cross-Tenant API isolation
    await expect(mapleClinician.getHealthRecord(acmeRecord.id)).rejects.toMatchObject({
      status: 404,
    });
    await expect(acmeClinician.getHealthRecord(mapleRecord.id)).rejects.toMatchObject({
      status: 404,
    });
    expect(await mapleClinician.searchHealthRecordsByEmployee(acmeEmployee.id)).toEqual([]);
    expect(await acmeClinician.searchHealthRecordsByEmployee(mapleEmployee.id)).toEqual([]);

    // PostgreSQL FORCE RLS isolation via app_user
    const mapleVisibleTenants = await withTenantTransaction(
      pools.appPool,
      mapleTenantId,
      async (client) => {
        const { rows } = await client.query<{ id: string }>('SELECT id FROM tenants');
        return rows.map((r) => r.id);
      },
    );
    expect(mapleVisibleTenants).toEqual([mapleTenantId]);

    const acmeVisibleRecords = await withTenantTransaction(
      pools.appPool,
      acmeOnboarded.tenant.id,
      async (client) => {
        const { rows } = await client.query<{ id: string }>('SELECT id FROM health_records');
        return rows.map((r) => r.id);
      },
    );
    expect(acmeVisibleRecords).toEqual([acmeRecord.id]);

    const unscopedRows = await pools.appPool.query<{ id: string }>(
      'SELECT id FROM tenant_vault_keys',
    );
    expect(unscopedRows.rows).toEqual([]);

    // Separation of duties: TenantAdmin and TenantManager receive 403 + DENIED AuditEntries
    await expect(mapleAdmin.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 403 });
    await expect(mapleManager.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 403 });
    await expect(
      fetch(`${vendorBaseUrl}/health-records/${mapleRecord.id}`, {
        headers: { authorization: `Bearer ${mapleAdmin.session.token}` },
      }).then((r) => r.status),
    ).resolves.toBe(403);
    await expect(
      fetch(`${vendorBaseUrl}/health-records/${mapleRecord.id}`, {
        headers: { authorization: `Bearer ${mapleManager.session.token}` },
      }).then((r) => r.status),
    ).resolves.toBe(403);

    const auditResp = await mapleAdmin.listAuditEntries();
    const deniedEntries = auditResp.entries.filter((e) => e.outcome === 'DENIED');
    expect(deniedEntries.some((e) => e.actorRoleCapability === 'TenantAdmin')).toBe(true);
    expect(deniedEntries.some((e) => e.actorRoleCapability === 'TenantManager')).toBe(true);

    const verification = await mapleAdmin.verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.chainValid).toBe(true);
    expect(verification.checkpointValid).toBe(true);

    // Vendor DB View reflects HYOK metadata accurately
    const vendorView = await mapleAdmin.getVendorDbView();
    expect(vendorView.tenant.keyProviderKind).toBe('tenant-kms');
    expect(vendorView.tenant.kmsEndpoint).toBe(kmsBaseUrl);
    expect(vendorView.tenant.kmsKeyUri).toBe(mapleKeyUri);
    expect(vendorView.tenantVaultKeys).toHaveLength(1);
    expect(vendorView.tenantVaultKeys[0]!.isKmsSlot).toBe(true);
    expect(vendorView.tenantVaultKeys[0]!.isRecoverySlot).toBe(false);

    // Raw SQL vendor DB breach proof across all tables
    const tables = [
      'tenants',
      'roles',
      'members',
      'employees',
      'tenant_vault_keys',
      'health_records',
      'health_record_versions',
      'audit_entries',
    ] as const;
    const dumpByTable: Record<string, string> = {};
    for (const table of tables) {
      const { rows } = await pools.adminPool.query(`SELECT * FROM ${table}`);
      dumpByTable[table] = JSON.stringify(rows);
    }
    const fullSqlDump = Object.values(dumpByTable).join('\n');
    const recordTablesDump = `${dumpByTable.health_records}\n${dumpByTable.health_record_versions}`;

    // Zero plaintext HealthRecord content, unwrapped keys, passwords, private keys, or KMS/IdP credentials
    expect(fullSqlDump).not.toContain(mapleCanary);
    expect(fullSqlDump).not.toContain(acmeCanary);
    expect(fullSqlDump).not.toContain(mapleOnboarded.vaultBundle.vaultKeyBase64);
    expect(fullSqlDump).not.toContain(mapleOnboarded.vaultBundle.blindIndexKeyBase64);
    expect(fullSqlDump).not.toContain(acmeOnboarded.vaultBundle.vaultKeyBase64);
    expect(fullSqlDump).not.toContain(acmeOnboarded.vaultBundle.blindIndexKeyBase64);
    expect(fullSqlDump).not.toContain('MapleAdminPassword!1');
    expect(fullSqlDump).not.toContain('MapleClinicianPassword!1');
    expect(fullSqlDump).not.toContain('MapleManagerPassword!1');
    expect(fullSqlDump).not.toContain('AcmeAdminPassword!1');
    expect(fullSqlDump).not.toContain('AcmeClinicianPassword!1');
    expect(fullSqlDump).not.toContain('BEGIN PRIVATE KEY');
    expect(fullSqlDump).not.toContain(TENANT_IDP_SECRET);
    expect(fullSqlDump).not.toContain(mapleOnboardingToken);
    expect(fullSqlDump).not.toContain(mapleRhToken);

    // Zero unblinded Employee links in HealthRecord / HealthRecordVersion tables
    expect(recordTablesDump).not.toContain(mapleEmployee.id);
    expect(recordTablesDump).not.toContain(acmeEmployee.id);
    expect(recordTablesDump).not.toContain('M-100');
    expect(recordTablesDump).not.toContain('A-100');
    expect(recordTablesDump).not.toContain('Jean-Luc Picard');
    expect(recordTablesDump).not.toContain('Alice Rivera');

    // Exact vault key slot invariant per Tenant
    const { rows: mapleSlots } = await pools.adminPool.query<{
      member_id: string | null;
      is_recovery_slot: boolean;
      is_kms_slot: boolean;
    }>(
      `SELECT member_id, is_recovery_slot, is_kms_slot
       FROM tenant_vault_keys
       WHERE tenant_id = $1`,
      [mapleTenantId],
    );
    expect(mapleSlots).toEqual([{ member_id: null, is_recovery_slot: false, is_kms_slot: true }]);

    const { rows: acmeSlots } = await pools.adminPool.query<{
      member_id: string | null;
      is_recovery_slot: boolean;
      is_kms_slot: boolean;
    }>(
      `SELECT member_id, is_recovery_slot, is_kms_slot
       FROM tenant_vault_keys
       WHERE tenant_id = $1`,
      [acmeOnboarded.tenant.id],
    );
    expect(acmeSlots).toHaveLength(2);
    expect(acmeSlots.filter((s) => s.is_kms_slot)).toHaveLength(0);
    expect(acmeSlots.filter((s) => s.is_recovery_slot)).toHaveLength(1);
    expect(acmeSlots.filter((s) => s.member_id !== null)).toHaveLength(1);
  });
});
