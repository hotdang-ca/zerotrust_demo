import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { ZeroTrustClient, combineShares } from '@zerotrust/sdk';
import { buildApp, createDbPools, runMigrations, type DbPools } from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

describe('Ticket 06: 2-of-3 Custodian Shamir recovery and per-record / per-Tenant CryptoShredding', () => {
  let pools: DbPools;
  let app: FastifyInstance;
  let baseUrl: string;
  let checkpointDir: string;

  beforeAll(async () => {
    await runMigrations();
    pools = createDbPools();
    checkpointDir = mkdtempSync(join(tmpdir(), 'zerotrust-ticket-06-'));
    app = buildApp({
      appPool: pools.appPool,
      adminPool: pools.adminPool,
      jwtSecret: 'test-jwt-secret-for-ticket-06',
      checkpointFilePath: join(checkpointDir, 'checkpoints.ndjson'),
    });
    baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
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
    await app.close();
    await pools.close();
    rmSync(checkpointDir, { recursive: true, force: true });
  });

  it('Custodian Recovery Proof: 1 RecoveryShare fails reconstruction, while any 2 of 3 RecoveryShares rotate to a new Vault Key epoch, restore full HealthRecord decryption for a brand-new RecordHolder after all prior RecordHolders are revoked, and log RECOVERY', async () => {
    const acme = await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician1@acme.test', password: 'AcmeClinician1Password!1' },
    });

    const acmeAdmin = await ZeroTrustClient.login(
      baseUrl,
      'admin@acme.test',
      'AcmeAdminPassword!1',
    );
    const clinician1 = await ZeroTrustClient.login(
      baseUrl,
      'clinician1@acme.test',
      'AcmeClinician1Password!1',
    );
    const managerSummary = await acmeAdmin.createMember({
      email: 'manager@acme.test',
      password: 'AcmeManagerPassword!1',
      roleCapability: 'TenantManager',
    });
    const manager = await ZeroTrustClient.login(
      baseUrl,
      'manager@acme.test',
      'AcmeManagerPassword!1',
    );

    const employee = await acmeAdmin.createEmployee({
      employeeCode: 'EMP-601',
      fullName: 'Jordan Ellis',
    });

    const record1 = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Intake before total key loss',
        notes: 'Sensitive mental-health intake note #1',
        riskLevel: 'moderate',
      },
    });
    await clinician1.appendHealthRecordVersion(record1.id, {
      summary: 'Follow-up before total key loss',
      notes: 'Sensitive mental-health follow-up note #2',
      riskLevel: 'low',
    });

    const record2 = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Second record before key loss',
        notes: 'Another confidential clinical note',
        riskLevel: 'high',
      },
    });

    // Total RecordHolder key loss: deactivate the sole RecordHolder
    await acmeAdmin.deactivateMember(acme.recordHolder.id);

    // Confirm zero active RecordHolder wrapped Vault Keys remain (only recovery slot exists)
    const { rows: preRecoveryKeys } = await pools.adminPool.query<{
      member_id: string | null;
      is_recovery_slot: boolean;
    }>(`SELECT member_id, is_recovery_slot FROM tenant_vault_keys WHERE tenant_id = $1`, [
      acme.tenant.id,
    ]);
    expect(preRecoveryKeys).toHaveLength(1);
    expect(preRecoveryKeys[0]!.is_recovery_slot).toBe(true);

    // TenantAdmin provisions a brand-new RecordHolder who has NO wrapped Vault Key yet
    const newClinicianSummary = await acmeAdmin.createMember({
      email: 'clinician-recovered@acme.test',
      password: 'NewClinicianPassword!1',
      roleCapability: 'RecordHolder',
    });
    const newClinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician-recovered@acme.test',
      'NewClinicianPassword!1',
    );
    await expect(newClinician.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 404 });

    // TenantManager is denied access to recovery endpoints (403 + DENIED)
    await expect(manager.getRecoverySlot()).rejects.toMatchObject({ status: 403 });
    const managerRecoverRes = await fetch(`${baseUrl}/keys/recover`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${manager.session.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        newEpoch: 2,
        targetMemberId: newClinicianSummary.id,
        targetWrappedVaultBundle: 'forged',
        recoveryWrappedVaultBundle: 'forged',
        rewrappedRecords: [],
      }),
    });
    expect(managerRecoverRes.status).toBe(403);

    // Proof part 1: A single Custodian RecoveryShare alone MUST fail reconstruction
    expect(() => combineShares([acme.recoveryShares[0]!])).toThrow(/at least 2/i);
    await expect(
      acmeAdmin.recoverVaultKey({
        recoveryShares: [acme.recoveryShares[0]!],
        targetMemberId: newClinicianSummary.id,
      }),
    ).rejects.toThrow(/at least 2/i);

    // Duplicate share also fails
    await expect(
      acmeAdmin.recoverVaultKey({
        recoveryShares: [acme.recoveryShares[1]!, acme.recoveryShares[1]!],
        targetMemberId: newClinicianSummary.id,
      }),
    ).rejects.toThrow(/duplicate/i);

    // Verify all three 2-of-3 pairs (1&2, 1&3, 2&3) reconstruct the identical recovery key
    const key12 = combineShares([acme.recoveryShares[0]!, acme.recoveryShares[1]!]);
    const key13 = combineShares([acme.recoveryShares[0]!, acme.recoveryShares[2]!]);
    const key23 = combineShares([acme.recoveryShares[1]!, acme.recoveryShares[2]!]);
    expect(key12).toEqual(key13);
    expect(key12).toEqual(key23);

    // Proof part 2: Any 2 of 3 Custodian RecoveryShares (e.g., shares 1 & 3) restore full access
    const recoveryResult = await acmeAdmin.recoverVaultKey({
      recoveryShares: [acme.recoveryShares[0]!, acme.recoveryShares[2]!],
      targetMemberId: newClinicianSummary.id,
    });

    expect(recoveryResult.epoch).toBe(2);
    expect(recoveryResult.targetMemberId).toBe(newClinicianSummary.id);
    expect(recoveryResult.rotationRequired).toBe(false);
    expect(recoveryResult.rewrappedRecordCount).toBe(2);
    expect(recoveryResult.recoveryShares).toHaveLength(3);

    // Brand-new RecordHolder can now unwrap epoch 2 and decrypt all historical HealthRecords & versions
    const v2Bundle = await newClinician.fetchAndUnwrapVaultBundle();
    expect(v2Bundle.epoch).toBe(2);
    expect(v2Bundle.vaultKeyBase64).not.toBe(acme.vaultBundle.vaultKeyBase64);

    const decrypted1 = await newClinician.getHealthRecord(record1.id);
    expect(decrypted1.vaultKeyEpoch).toBe(2);
    expect(decrypted1.versions.map((v) => v.payload.notes)).toEqual([
      'Sensitive mental-health intake note #1',
      'Sensitive mental-health follow-up note #2',
    ]);

    const decrypted2 = await newClinician.getHealthRecord(record2.id);
    expect(decrypted2.vaultKeyEpoch).toBe(2);
    expect(decrypted2.versions[0]!.payload.notes).toBe('Another confidential clinical note');

    // Blind Employee lookup still works after recovery
    const found = await newClinician.searchHealthRecordsByEmployee(employee.id);
    expect(found.map((r) => r.id).sort()).toEqual([record1.id, record2.id].sort());

    // Proof part 3: A different pair of the newly issued 3 RecoveryShares (shares 2 & 3) can also recover again
    const secondNewClinicianSummary = await acmeAdmin.createMember({
      email: 'clinician-recovered-2@acme.test',
      password: 'NewClinicianPassword!2',
      roleCapability: 'RecordHolder',
    });
    const secondRecovery = await acmeAdmin.recoverVaultKey({
      recoveryShares: [recoveryResult.recoveryShares[1]!, recoveryResult.recoveryShares[2]!],
      targetMemberId: secondNewClinicianSummary.id,
    });
    expect(secondRecovery.epoch).toBe(3);

    const secondNewClinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician-recovered-2@acme.test',
      'NewClinicianPassword!2',
    );
    const decryptedAfterSecondRecovery = await secondNewClinician.getHealthRecord(record1.id);
    expect(decryptedAfterSecondRecovery.vaultKeyEpoch).toBe(3);
    expect(decryptedAfterSecondRecovery.versions[1]!.payload.summary).toBe(
      'Follow-up before total key loss',
    );

    // AuditEntries contain RECOVERY entries and DENIED entries for manager, and verify cleanly
    const { entries } = await acmeAdmin.listAuditEntries();
    const recoveryEntries = entries.filter((e) => e.action === 'RECOVERY');
    expect(recoveryEntries).toHaveLength(2);
    expect(recoveryEntries[0]!.targetType).toBe('Tenant');
    expect(recoveryEntries[0]!.targetId).toBe(acme.tenant.id);
    expect(
      entries.filter((e) => e.action === 'DENIED' && e.actorMemberId === managerSummary.id).length,
    ).toBeGreaterThanOrEqual(2);

    const verification = await acmeAdmin.verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.chainValid).toBe(true);
    expect(verification.checkpointValid).toBe(true);
  });

  it('allows a RecordHolder to crypto-shred an individual HealthRecord (destroying wrapped_dek, marking shredded_at, logging SHRED), rendering it unreadable even with a valid Vault Key while keeping sibling records and AuditEntries intact and verifiable', async () => {
    const acme = await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician@acme.test', password: 'AcmeClinicianPassword!1' },
    });

    const acmeAdmin = await ZeroTrustClient.login(
      baseUrl,
      'admin@acme.test',
      'AcmeAdminPassword!1',
    );
    const clinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@acme.test',
      'AcmeClinicianPassword!1',
    );
    const managerSummary = await acmeAdmin.createMember({
      email: 'manager@acme.test',
      password: 'AcmeManagerPassword!1',
      roleCapability: 'TenantManager',
    });
    const manager = await ZeroTrustClient.login(
      baseUrl,
      'manager@acme.test',
      'AcmeManagerPassword!1',
    );

    const employee = await acmeAdmin.createEmployee({
      employeeCode: 'EMP-602',
      fullName: 'Morgan Reid',
    });

    const recordToShred = await clinician.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Record to be shredded',
        notes: 'Highly sensitive therapy session to permanently destroy',
        riskLevel: 'high',
      },
    });
    const siblingRecord = await clinician.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Active sibling record',
        notes: 'Remains readable after sibling is shredded',
        riskLevel: 'low',
      },
    });

    // Non-RecordHolders (TenantAdmin and TenantManager) are denied per-record shredding (403 + DENIED)
    await expect(acmeAdmin.shredHealthRecord(recordToShred.id)).rejects.toMatchObject({
      status: 403,
    });
    await expect(manager.shredHealthRecord(recordToShred.id)).rejects.toMatchObject({
      status: 403,
    });

    // RecordHolder triggers per-HealthRecord CryptoShredding
    const shredResult = await clinician.shredHealthRecord(recordToShred.id);
    expect(shredResult.id).toBe(recordToShred.id);
    expect(shredResult.tenantId).toBe(acme.tenant.id);
    expect(shredResult.shreddedAt).toBeTruthy();

    // Shredding an already-shredded record returns 409
    await expect(clinician.shredHealthRecord(recordToShred.id)).rejects.toMatchObject({
      status: 409,
    });

    // Raw DB check: wrapped_dek is NULL, shredded_at is set, ciphertext version row still exists but has no DEK
    const { rows: rawRecordRows } = await pools.adminPool.query<{
      id: string;
      wrapped_dek: string | null;
      shredded_at: Date | null;
    }>(`SELECT id, wrapped_dek, shredded_at FROM health_records WHERE id = $1`, [recordToShred.id]);
    expect(rawRecordRows).toHaveLength(1);
    expect(rawRecordRows[0]!.wrapped_dek).toBeNull();
    expect(rawRecordRows[0]!.shredded_at).not.toBeNull();

    const { rows: rawVersionRows } = await pools.adminPool.query<{ id: string }>(
      `SELECT id FROM health_record_versions WHERE health_record_id = $1`,
      [recordToShred.id],
    );
    expect(rawVersionRows).toHaveLength(1);

    // Authorized RecordHolder with a valid Vault Key can no longer decrypt or version the shredded record
    await expect(clinician.getHealthRecord(recordToShred.id)).rejects.toThrow(/crypto-shredded/i);
    await expect(
      clinician.appendHealthRecordVersion(recordToShred.id, {
        summary: 'Cannot append',
        notes: 'Should fail on shredded record',
      }),
    ).rejects.toThrow(/crypto-shredded/i);

    // Sibling active HealthRecord remains readable and searchable by Employee blind index
    const searchResults = await clinician.searchHealthRecordsByEmployee(employee.id);
    expect(searchResults.map((r) => r.id)).toEqual([siblingRecord.id]);
    expect(searchResults[0]!.versions[0]!.payload.notes).toBe(
      'Remains readable after sibling is shredded',
    );

    // AuditEntries log SHRED for the record and DENIED for admin/manager, and chain + checkpoint verify cleanly
    const { entries } = await acmeAdmin.listAuditEntries();
    const shredEntries = entries.filter((e) => e.action === 'SHRED');
    expect(shredEntries).toHaveLength(1);
    expect(shredEntries[0]!.actorMemberId).toBe(acme.recordHolder.id);
    expect(shredEntries[0]!.targetType).toBe('HealthRecord');
    expect(shredEntries[0]!.targetId).toBe(recordToShred.id);

    expect(entries.some((e) => e.action === 'DENIED' && e.actorMemberId === acme.admin.id)).toBe(
      true,
    );
    expect(
      entries.some((e) => e.action === 'DENIED' && e.actorMemberId === managerSummary.id),
    ).toBe(true);

    const verification = await acmeAdmin.verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.chainValid).toBe(true);
    expect(verification.checkpointValid).toBe(true);
  });

  it('allows a TenantAdmin to trigger full-Tenant CryptoShredding (destroying all wrapped Vault Keys, recovery slot, and wrapped DEKs, marking Tenant shredded, logging SHRED), rendering all HealthRecords permanently unreadable while keeping AuditEntries verifiable and other Tenants unaffected', async () => {
    const acme = await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician@acme.test', password: 'AcmeClinicianPassword!1' },
    });
    const globex = await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Globex Corp',
      admin: { email: 'admin@globex.test', password: 'GlobexAdminPassword!1' },
      recordHolder: { email: 'clinician@globex.test', password: 'GlobexClinicianPassword!1' },
    });

    const acmeAdmin = await ZeroTrustClient.login(
      baseUrl,
      'admin@acme.test',
      'AcmeAdminPassword!1',
    );
    const acmeClinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@acme.test',
      'AcmeClinicianPassword!1',
    );
    const acmeManagerSummary = await acmeAdmin.createMember({
      email: 'manager@acme.test',
      password: 'AcmeManagerPassword!1',
      roleCapability: 'TenantManager',
    });
    const acmeManager = await ZeroTrustClient.login(
      baseUrl,
      'manager@acme.test',
      'AcmeManagerPassword!1',
    );
    const globexAdmin = await ZeroTrustClient.login(
      baseUrl,
      'admin@globex.test',
      'GlobexAdminPassword!1',
    );
    const globexClinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@globex.test',
      'GlobexClinicianPassword!1',
    );

    const acmeEmployee = await acmeAdmin.createEmployee({
      employeeCode: 'EMP-603',
      fullName: 'Riley Parker',
    });
    const globexEmployee = await globexAdmin.createEmployee({
      employeeCode: 'EMP-901',
      fullName: 'Samira Chen',
    });

    const acmeRecord1 = await acmeClinician.createHealthRecord({
      employeeId: acmeEmployee.id,
      payload: {
        summary: 'Acme record 1',
        notes: 'Confidential Acme note 1',
        riskLevel: 'moderate',
      },
    });
    const acmeRecord2 = await acmeClinician.createHealthRecord({
      employeeId: acmeEmployee.id,
      payload: {
        summary: 'Acme record 2',
        notes: 'Confidential Acme note 2',
        riskLevel: 'high',
      },
    });
    const globexRecord = await globexClinician.createHealthRecord({
      employeeId: globexEmployee.id,
      payload: {
        summary: 'Globex active record',
        notes: 'Must remain untouched when Acme shreds',
        riskLevel: 'low',
      },
    });

    // Non-TenantAdmins (RecordHolder and TenantManager) are denied full-Tenant shredding (403 + DENIED)
    await expect(acmeClinician.shredTenant()).rejects.toMatchObject({ status: 403 });
    await expect(acmeManager.shredTenant()).rejects.toMatchObject({ status: 403 });

    // TenantAdmin triggers full-Tenant CryptoShredding
    const shredResult = await acmeAdmin.shredTenant();
    expect(shredResult.tenantId).toBe(acme.tenant.id);
    expect(shredResult.shreddedAt).toBeTruthy();
    expect(shredResult.destroyedVaultKeyCount).toBe(2); // clinician + recovery slot
    expect(shredResult.shreddedRecordCount).toBe(2);

    // Second shred attempt returns 409
    await expect(acmeAdmin.shredTenant()).rejects.toMatchObject({ status: 409 });

    // Raw DB verification: 0 vault keys (including recovery slot), all DEKs NULL, tenant marked shredded
    const { rows: acmeVaultKeys } = await pools.adminPool.query<{ id: string }>(
      `SELECT id FROM tenant_vault_keys WHERE tenant_id = $1`,
      [acme.tenant.id],
    );
    expect(acmeVaultKeys).toHaveLength(0);

    const { rows: acmeRecords } = await pools.adminPool.query<{
      id: string;
      wrapped_dek: string | null;
      shredded_at: Date | null;
    }>(`SELECT id, wrapped_dek, shredded_at FROM health_records WHERE tenant_id = $1`, [
      acme.tenant.id,
    ]);
    expect(acmeRecords).toHaveLength(2);
    expect(acmeRecords.every((r) => r.wrapped_dek === null && r.shredded_at !== null)).toBe(true);

    const { rows: acmeTenantRows } = await pools.adminPool.query<{
      shredded_at: Date | null;
      rotation_required: boolean;
    }>(`SELECT shredded_at, rotation_required FROM tenants WHERE id = $1`, [acme.tenant.id]);
    expect(acmeTenantRows[0]!.shredded_at).not.toBeNull();
    expect(acmeTenantRows[0]!.rotation_required).toBe(false);

    // RecordHolder can no longer fetch Vault Key, decrypt records, create records, or recover via Custodians
    await expect(acmeClinician.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 404 });
    await expect(acmeClinician.getHealthRecord(acmeRecord1.id)).rejects.toThrow();
    await expect(acmeClinician.getHealthRecord(acmeRecord2.id)).rejects.toThrow();
    await expect(acmeAdmin.getRecoverySlot()).rejects.toMatchObject({ status: 409 });
    await expect(
      acmeAdmin.recoverVaultKey({
        recoveryShares: [acme.recoveryShares[0]!, acme.recoveryShares[1]!],
        targetMemberId: acme.recordHolder.id,
      }),
    ).rejects.toMatchObject({ status: 409 });

    // Even querying raw /health-records/:id directly shows wrappedDek=null so even a cached Vault Key cannot decrypt
    const rawResp = await fetch(`${baseUrl}/health-records/${acmeRecord1.id}`, {
      headers: { authorization: `Bearer ${acmeClinician.session.token}` },
    });
    expect(rawResp.status).toBe(200);
    const rawBody = (await rawResp.json()) as {
      wrappedDek: string | null;
      shreddedAt: string | null;
    };
    expect(rawBody.wrappedDek).toBeNull();
    expect(rawBody.shreddedAt).not.toBeNull();

    // Globex Corp is completely unaffected
    const globexDecrypted = await globexClinician.getHealthRecord(globexRecord.id);
    expect(globexDecrypted.versions[0]!.payload.notes).toBe(
      'Must remain untouched when Acme shreds',
    );
    expect(globex.tenant.id).not.toBe(acme.tenant.id);

    // Acme's AuditEntries log SHRED for the Tenant + DENIED for clinician/manager, and remain verifiable
    const { entries } = await acmeAdmin.listAuditEntries();
    const tenantShredEntries = entries.filter(
      (e) => e.action === 'SHRED' && e.targetType === 'Tenant',
    );
    expect(tenantShredEntries).toHaveLength(1);
    expect(tenantShredEntries[0]!.actorMemberId).toBe(acme.admin.id);
    expect(tenantShredEntries[0]!.targetId).toBe(acme.tenant.id);

    expect(
      entries.some((e) => e.action === 'DENIED' && e.actorMemberId === acme.recordHolder.id),
    ).toBe(true);
    expect(
      entries.some((e) => e.action === 'DENIED' && e.actorMemberId === acmeManagerSummary.id),
    ).toBe(true);

    const verification = await acmeAdmin.verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.chainValid).toBe(true);
    expect(verification.checkpointValid).toBe(true);
  });
});
