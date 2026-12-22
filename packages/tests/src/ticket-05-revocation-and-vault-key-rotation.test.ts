import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  ClientAsymmetricKeyProvider,
  ZeroTrustClient,
  combineShares,
  unwrapRecordDek,
  unwrapVaultBundleWithRecoveryKey,
} from '@zerotrust/sdk';
import { buildApp, createDbPools, runMigrations, type DbPools } from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

describe('Ticket 05: Two-step RecordHolder revocation and Vault Key epoch rotation', () => {
  let pools: DbPools;
  let app: FastifyInstance;
  let baseUrl: string;
  let checkpointDir: string;

  beforeAll(async () => {
    await runMigrations();
    pools = createDbPools();
    checkpointDir = mkdtempSync(join(tmpdir(), 'zerotrust-ticket-05-'));
    app = buildApp({
      appPool: pools.appPool,
      adminPool: pools.adminPool,
      jwtSecret: 'test-jwt-secret-for-ticket-05',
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

  it('allows TenantAdmin to revoke a RecordHolder by demotion or deactivation, deletes their wrapped Vault Key, sets rotation_required, records KEY_GRANT/KEY_REVOKE, and immediately blocks their active session with 403 + DENIED', async () => {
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

    const employee = await acmeAdmin.createEmployee({
      employeeCode: 'EMP-501',
      fullName: 'Avery Quinn',
    });
    const record = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Baseline counseling intake',
        notes: 'Confidential mental-health baseline before revocation test',
        riskLevel: 'low',
      },
    });

    // Provision two additional RecordHolders and grant both the epoch-1 Vault Key
    const clinician2Summary = await acmeAdmin.createMember({
      email: 'clinician2@acme.test',
      password: 'AcmeClinician2Password!1',
      roleCapability: 'RecordHolder',
    });
    const clinician3Summary = await acmeAdmin.createMember({
      email: 'clinician3@acme.test',
      password: 'AcmeClinician3Password!1',
      roleCapability: 'RecordHolder',
    });

    await clinician1.grantVaultKey(clinician2Summary.id);
    await clinician1.grantVaultKey(clinician3Summary.id);

    const clinician2 = await ZeroTrustClient.login(
      baseUrl,
      'clinician2@acme.test',
      'AcmeClinician2Password!1',
    );
    const clinician3 = await ZeroTrustClient.login(
      baseUrl,
      'clinician3@acme.test',
      'AcmeClinician3Password!1',
    );

    // Confirm both newly granted RecordHolders can read the record before revocation
    expect((await clinician2.getHealthRecord(record.id)).id).toBe(record.id);
    expect((await clinician3.getHealthRecord(record.id)).id).toBe(record.id);

    // 1) TenantAdmin demotes clinician2 from RecordHolder -> TenantManager
    const demoted = await acmeAdmin.assignMemberRole(clinician2Summary.id, 'TenantManager');
    expect(demoted.roleCapability).toBe('TenantManager');

    // Wrapped Vault Key for clinician2 is immediately deleted, and rotation_required is set to true
    const { rows: clinician2Keys } = await pools.adminPool.query<{ id: string }>(
      `SELECT id FROM tenant_vault_keys WHERE tenant_id = $1 AND member_id = $2`,
      [acme.tenant.id, clinician2Summary.id],
    );
    expect(clinician2Keys).toHaveLength(0);

    const { rows: tenantAfterDemote } = await pools.adminPool.query<{
      rotation_required: boolean;
      current_vault_epoch: number;
    }>(`SELECT rotation_required, current_vault_epoch FROM tenants WHERE id = $1`, [
      acme.tenant.id,
    ]);
    expect(tenantAfterDemote[0]).toEqual({
      rotation_required: true,
      current_vault_epoch: 1,
    });

    // Demoted clinician2's ALREADY-ISSUED JWT is immediately blocked with 403 on vault and record endpoints
    await expect(clinician2.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 403 });
    await expect(clinician2.getHealthRecord(record.id)).rejects.toMatchObject({ status: 403 });

    // 2) TenantAdmin deactivates clinician3
    const deactivated = await acmeAdmin.deactivateMember(clinician3Summary.id);
    expect(deactivated.active).toBe(false);

    const { rows: clinician3Keys } = await pools.adminPool.query<{ id: string }>(
      `SELECT id FROM tenant_vault_keys WHERE tenant_id = $1 AND member_id = $2`,
      [acme.tenant.id, clinician3Summary.id],
    );
    expect(clinician3Keys).toHaveLength(0);

    // Deactivated clinician3's ALREADY-ISSUED JWT is immediately blocked with 403, and re-login is rejected
    await expect(clinician3.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 403 });
    await expect(clinician3.listMembers()).rejects.toMatchObject({ status: 403 });
    await expect(
      ZeroTrustClient.login(baseUrl, 'clinician3@acme.test', 'AcmeClinician3Password!1'),
    ).rejects.toMatchObject({ status: 404 });

    // Non-TenantAdmin cannot deactivate Members (403 + DENIED)
    await expect(clinician1.deactivateMember(clinician2Summary.id)).rejects.toMatchObject({
      status: 403,
    });

    // AuditEntries record KEY_GRANT (for both grants), KEY_REVOKE (for both revocations), and DENIED entries
    const { entries } = await acmeAdmin.listAuditEntries();
    const keyGrants = entries.filter((e) => e.action === 'KEY_GRANT');
    expect(keyGrants.map((e) => e.targetId)).toEqual([clinician2Summary.id, clinician3Summary.id]);

    const keyRevokes = entries.filter((e) => e.action === 'KEY_REVOKE');
    expect(keyRevokes.map((e) => e.targetId)).toEqual([clinician2Summary.id, clinician3Summary.id]);
    expect(keyRevokes.every((e) => e.actorMemberId === acme.admin.id)).toBe(true);

    const deniedForRevoked = entries.filter(
      (e) =>
        e.action === 'DENIED' &&
        (e.actorMemberId === clinician2Summary.id || e.actorMemberId === clinician3Summary.id),
    );
    expect(deniedForRevoked.length).toBeGreaterThanOrEqual(4);

    // Entire audit chain and external Ed25519 checkpoint remain cryptographically valid
    const verification = await acmeAdmin.verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.chainValid).toBe(true);
    expect(verification.checkpointValid).toBe(true);
  });

  it('allows an active RecordHolder to detect rotation_required, rotate Vault Key to epoch v+1, wrap for remaining active RecordHolders + recovery slot, re-wrap non-shredded DEKs, clear rotation_required, and log KEY_ROTATE', async () => {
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

    const clinician2Summary = await acmeAdmin.createMember({
      email: 'clinician2@acme.test',
      password: 'AcmeClinician2Password!1',
      roleCapability: 'RecordHolder',
    });
    const clinician3Summary = await acmeAdmin.createMember({
      email: 'clinician3@acme.test',
      password: 'AcmeClinician3Password!1',
      roleCapability: 'RecordHolder',
    });
    const managerSummary = await acmeAdmin.createMember({
      email: 'manager@acme.test',
      password: 'AcmeManagerPassword!1',
      roleCapability: 'TenantManager',
    });

    await clinician1.grantVaultKey(clinician2Summary.id);
    await clinician1.grantVaultKey(clinician3Summary.id);

    const clinician2 = await ZeroTrustClient.login(
      baseUrl,
      'clinician2@acme.test',
      'AcmeClinician2Password!1',
    );
    const manager = await ZeroTrustClient.login(
      baseUrl,
      'manager@acme.test',
      'AcmeManagerPassword!1',
    );

    const employee = await acmeAdmin.createEmployee({
      employeeCode: 'EMP-502',
      fullName: 'Taylor Brooks',
    });

    // Create two HealthRecords under epoch 1 (one with multiple versions)
    const record1 = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Session 1',
        notes: 'Initial intake under epoch 1',
        riskLevel: 'moderate',
      },
    });
    await clinician1.appendHealthRecordVersion(record1.id, {
      summary: 'Session 1 follow-up',
      notes: 'Updated notes under epoch 1',
      riskLevel: 'low',
    });

    const record2 = await clinician2.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Session 2',
        notes: 'Second record under epoch 1',
        riskLevel: 'low',
      },
    });

    // Before revocation, rotationRequired is false
    const beforeContext = await clinician1.getVaultRotationContext();
    expect(beforeContext.currentEpoch).toBe(1);
    expect(beforeContext.rotationRequired).toBe(false);
    expect(beforeContext.activeRecordHolders).toHaveLength(3);
    expect(beforeContext.recordsToRewrap).toHaveLength(2);

    // TenantAdmin revokes clinician3 -> rotationRequired becomes true
    await acmeAdmin.assignMemberRole(clinician3Summary.id, 'TenantManager');

    const pendingContext = await clinician1.getVaultRotationContext();
    expect(pendingContext.currentEpoch).toBe(1);
    expect(pendingContext.rotationRequired).toBe(true);
    expect(pendingContext.activeRecordHolders.map((m) => m.memberId).sort()).toEqual(
      [acme.recordHolder.id, clinician2Summary.id].sort(),
    );
    expect(pendingContext.recordsToRewrap.map((r) => r.id).sort()).toEqual(
      [record1.id, record2.id].sort(),
    );

    // Non-RecordHolders (TenantAdmin, TenantManager) are rejected with 403 + DENIED on rotation endpoints
    for (const nonHolder of [acmeAdmin, manager]) {
      await expect(nonHolder.getVaultRotationContext()).rejects.toMatchObject({ status: 403 });
      const rotateRes = await fetch(`${baseUrl}/keys/rotate`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${nonHolder.session.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          newEpoch: 2,
          memberWrappedVaultBundles: [],
          recoveryWrappedVaultBundle: 'forged',
          rewrappedRecords: [],
        }),
      });
      expect(rotateRes.status).toBe(403);
    }

    // Active RecordHolder executes epoch rotation (v1 -> v2)
    const rotated = await clinician1.rotateVaultKey();
    expect(rotated.epoch).toBe(2);
    expect(rotated.rotationRequired).toBe(false);
    expect(rotated.rewrappedRecordCount).toBe(2);
    expect(rotated.recipientCount).toBe(2);
    expect(rotated.recoveryShares).toHaveLength(3);

    // Post-rotation context shows epoch 2 and rotationRequired = false
    const afterContext = await clinician1.getVaultRotationContext();
    expect(afterContext.currentEpoch).toBe(2);
    expect(afterContext.rotationRequired).toBe(false);

    // Remaining active RecordHolders (clinician1 & clinician2) can unwrap epoch 2 and decrypt all pre-existing records
    const v2Bundle1 = await clinician1.fetchAndUnwrapVaultBundle();
    const v2Bundle2 = await clinician2.fetchAndUnwrapVaultBundle();
    expect(v2Bundle1.epoch).toBe(2);
    expect(v2Bundle1).toEqual(v2Bundle2);
    expect(v2Bundle1.vaultKeyBase64).not.toBe(acme.vaultBundle.vaultKeyBase64);

    const decryptedR1 = await clinician2.getHealthRecord(record1.id);
    expect(decryptedR1.vaultKeyEpoch).toBe(2);
    expect(decryptedR1.versions.map((v) => v.payload.summary)).toEqual([
      'Session 1',
      'Session 1 follow-up',
    ]);

    const decryptedR2 = await clinician1.getHealthRecord(record2.id);
    expect(decryptedR2.vaultKeyEpoch).toBe(2);
    expect(decryptedR2.versions[0]!.payload.notes).toBe('Second record under epoch 1');

    // Blind Employee lookup still works after rotation and finds both re-wrapped records plus a newly written v2 record
    const record3 = await clinician2.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Post-rotation session',
        notes: 'Written directly under epoch 2',
        riskLevel: 'low',
      },
    });
    expect(record3.vaultKeyEpoch).toBe(2);

    const foundByEmployee = await clinician1.searchHealthRecordsByEmployee(employee.id);
    expect(foundByEmployee.map((r) => r.id).sort()).toEqual(
      [record1.id, record2.id, record3.id].sort(),
    );

    // Recovery slot for epoch 2 is stored in PostgreSQL and unwrappable with any 2 of the 3 new RecoveryShares
    const { rows: vaultKeyRows } = await pools.adminPool.query<{
      epoch: number;
      member_id: string | null;
      is_recovery_slot: boolean;
      wrapped_vault_bundle: string;
    }>(
      `SELECT epoch, member_id, is_recovery_slot, wrapped_vault_bundle
       FROM tenant_vault_keys
       WHERE tenant_id = $1`,
      [acme.tenant.id],
    );
    expect(vaultKeyRows).toHaveLength(3); // clinician1 + clinician2 + recovery slot (epoch 1 cleaned up)
    expect(vaultKeyRows.every((r) => r.epoch === 2)).toBe(true);
    expect(vaultKeyRows.some((r) => r.member_id === clinician3Summary.id)).toBe(false);
    expect(vaultKeyRows.some((r) => r.member_id === managerSummary.id)).toBe(false);

    const recoverySlotRow = vaultKeyRows.find((r) => r.is_recovery_slot)!;
    const reconstructedRecoveryKey = combineShares([
      rotated.recoveryShares[0]!,
      rotated.recoveryShares[2]!,
    ]);
    const recoveredV2Bundle = await unwrapVaultBundleWithRecoveryKey(
      recoverySlotRow.wrapped_vault_bundle,
      reconstructedRecoveryKey,
      2,
    );
    expect(recoveredV2Bundle).toEqual(v2Bundle1);

    // AuditEntries contain KEY_ROTATE and full chain + checkpoint verify cleanly
    const { entries } = await acmeAdmin.listAuditEntries();
    const keyRotates = entries.filter((e) => e.action === 'KEY_ROTATE');
    expect(keyRotates).toHaveLength(1);
    expect(keyRotates[0]!.actorMemberId).toBe(acme.recordHolder.id);
    expect(keyRotates[0]!.targetType).toBe('Tenant');
    expect(keyRotates[0]!.targetId).toBe(acme.tenant.id);

    const verification = await acmeAdmin.verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.chainValid).toBe(true);
    expect(verification.checkpointValid).toBe(true);
  });

  it('Revocation & Forward Secrecy Proof: revoked RecordHolder is blocked by API (403 + DENIED) and cached v1 Vault Key fails decryption against raw SQL dump of re-wrapped and newly written HealthRecords', async () => {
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

    const clinician2Summary = await acmeAdmin.createMember({
      email: 'clinician2@acme.test',
      password: 'AcmeClinician2Password!1',
      roleCapability: 'RecordHolder',
    });
    await clinician1.grantVaultKey(clinician2Summary.id);

    const clinician2 = await ZeroTrustClient.login(
      baseUrl,
      'clinician2@acme.test',
      'AcmeClinician2Password!1',
    );

    const employee = await acmeAdmin.createEmployee({
      employeeCode: 'EMP-503',
      fullName: 'Casey Morgan',
    });

    const preRevocationSecret = 'PRE_REVOCATION_CONFIDENTIAL_THERAPY_NOTE_XYZ';
    const preRevocationRecord = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Pre-revocation session',
        notes: preRevocationSecret,
        riskLevel: 'high',
      },
    });

    // Also create a second record and mark it shredded in DB to verify rotation skips shredded records
    const shreddedRecord = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Shredded session',
        notes: 'Will be shredded before rotation',
        riskLevel: 'low',
      },
    });
    await pools.adminPool.query(
      `UPDATE health_records
       SET wrapped_dek = NULL, shredded_at = now()
       WHERE id = $1`,
      [shreddedRecord.id],
    );

    // Adversarial setup: clinician2 caches their v1 Vault Bundle BEFORE being revoked
    const cachedV1Bundle = await clinician2.fetchAndUnwrapVaultBundle();
    expect(cachedV1Bundle.epoch).toBe(1);

    // Step 1: TenantAdmin revokes clinician2's RecordHolder Role
    await acmeAdmin.assignMemberRole(clinician2Summary.id, 'TenantManager');

    // Immediately blocked by API with 403 + DENIED AuditEntry
    await expect(clinician2.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 403 });
    await expect(clinician2.getHealthRecord(preRevocationRecord.id)).rejects.toMatchObject({
      status: 403,
    });
    await expect(clinician2.searchHealthRecordsByEmployee(employee.id)).rejects.toMatchObject({
      status: 403,
    });
    await expect(clinician2.getVaultRotationContext()).rejects.toMatchObject({ status: 403 });

    // Stale/incomplete rotation submissions are rejected atomically with 409
    const staleEpochRes = await fetch(`${baseUrl}/keys/rotate`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${clinician1.session.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        newEpoch: 3, // expected 2
        memberWrappedVaultBundles: [],
        recoveryWrappedVaultBundle: 'dummy',
        rewrappedRecords: [],
      }),
    });
    expect(staleEpochRes.status).toBe(409);

    const missingRecordsRes = await fetch(`${baseUrl}/keys/rotate`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${clinician1.session.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        newEpoch: 2,
        memberWrappedVaultBundles: [
          { memberId: acme.recordHolder.id, wrappedVaultBundle: 'dummy' },
        ],
        recoveryWrappedVaultBundle: 'dummy',
        rewrappedRecords: [], // missing preRevocationRecord
      }),
    });
    expect(missingRecordsRes.status).toBe(409);

    // Step 2: Active clinician1 rotates Vault Key to epoch 2 (skips the shredded record)
    const rotated = await clinician1.rotateVaultKey();
    expect(rotated.epoch).toBe(2);
    expect(rotated.rotationRequired).toBe(false);
    expect(rotated.rewrappedRecordCount).toBe(1);
    expect(rotated.recipientCount).toBe(1);

    // Post-rotation: clinician1 writes a new HealthRecord under epoch 2
    const postRevocationSecret = 'POST_REVOCATION_CONFIDENTIAL_THERAPY_NOTE_999';
    const postRevocationRecord = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Post-revocation session',
        notes: postRevocationSecret,
        riskLevel: 'high',
      },
    });

    // Adversarial SQL breach simulation: dump raw health_records and tenant_vault_keys from Postgres
    const { rows: rawRecords } = await pools.adminPool.query<{
      id: string;
      tenant_id: string;
      employee_blind_index: string;
      wrapped_dek: string | null;
      vault_key_epoch: number;
      shredded_at: Date | null;
    }>(
      `SELECT id, tenant_id, employee_blind_index, wrapped_dek, vault_key_epoch, shredded_at
       FROM health_records
       WHERE tenant_id = $1`,
      [acme.tenant.id],
    );

    const rawPreRecord = rawRecords.find((r) => r.id === preRevocationRecord.id)!;
    const rawPostRecord = rawRecords.find((r) => r.id === postRevocationRecord.id)!;
    const rawShreddedRecord = rawRecords.find((r) => r.id === shreddedRecord.id)!;

    expect(rawPreRecord.vault_key_epoch).toBe(2);
    expect(rawPostRecord.vault_key_epoch).toBe(2);
    expect(rawShreddedRecord.wrapped_dek).toBeNull();
    expect(rawShreddedRecord.shredded_at).not.toBeNull();

    // Revoked clinician2's cached v1 Vault Key CANNOT unwrap the re-wrapped OR newly written record DEK
    for (const rawRecord of [rawPreRecord, rawPostRecord]) {
      await expect(
        unwrapRecordDek(
          rawRecord.wrapped_dek!,
          cachedV1Bundle.vaultKeyBase64,
          rawRecord.tenant_id,
          rawRecord.id,
          rawRecord.vault_key_epoch,
        ),
      ).rejects.toThrow();

      // Even spoofing epoch=1 in AAD fails AES-GCM authentication
      await expect(
        unwrapRecordDek(
          rawRecord.wrapped_dek!,
          cachedV1Bundle.vaultKeyBase64,
          rawRecord.tenant_id,
          rawRecord.id,
          1,
        ),
      ).rejects.toThrow();
    }

    // Revoked clinician2's private key CANNOT unwrap any epoch-2 Vault Bundle stored in Postgres
    const { rows: rawVaultKeys } = await pools.adminPool.query<{
      member_id: string | null;
      is_recovery_slot: boolean;
      wrapped_vault_bundle: string;
    }>(
      `SELECT member_id, is_recovery_slot, wrapped_vault_bundle
       FROM tenant_vault_keys
       WHERE tenant_id = $1`,
      [acme.tenant.id],
    );
    expect(rawVaultKeys.some((r) => r.member_id === clinician2Summary.id)).toBe(false);

    const keyProvider = new ClientAsymmetricKeyProvider();
    for (const row of rawVaultKeys) {
      await expect(
        keyProvider.unwrapVaultKey(row.wrapped_vault_bundle, {
          privateKey: clinician2.session.privateKey,
        }),
      ).rejects.toThrow();
    }

    // Exhaustive breach assertion: zero plaintext secrets or unblinded Employee links in raw PostgreSQL rows
    const v2Bundle = await clinician1.fetchAndUnwrapVaultBundle();
    const { rows: rawVersions } = await pools.adminPool.query(
      `SELECT * FROM health_record_versions WHERE tenant_id = $1`,
      [acme.tenant.id],
    );
    const { rows: rawMembers } = await pools.adminPool.query<{
      encrypted_private_key: string;
    }>(`SELECT * FROM members WHERE tenant_id = $1`, [acme.tenant.id]);
    const serializedDump = JSON.stringify({
      rawRecords,
      rawVersions,
      rawVaultKeys,
      rawMembers,
    });
    expect(serializedDump).not.toContain(preRevocationSecret);
    expect(serializedDump).not.toContain(postRevocationSecret);
    expect(serializedDump).not.toContain(cachedV1Bundle.vaultKeyBase64);
    expect(serializedDump).not.toContain(v2Bundle.vaultKeyBase64);
    expect(serializedDump).not.toContain(v2Bundle.blindIndexKeyBase64);
    expect(serializedDump).not.toContain('AcmeClinician1Password!1');
    expect(serializedDump).not.toContain('AcmeClinician2Password!1');
    expect(serializedDump).not.toContain('AcmeAdminPassword!1');
    expect(serializedDump).not.toContain(employee.id);
    expect(serializedDump).not.toContain('EMP-503');
    expect(serializedDump).not.toContain('Casey Morgan');

    for (const memberRow of rawMembers) {
      const rawKeyBytes = Buffer.from(memberRow.encrypted_private_key, 'base64');
      await expect(
        globalThis.crypto.subtle.importKey(
          'pkcs8',
          rawKeyBytes,
          { name: 'RSA-OAEP', hash: 'SHA-256' },
          false,
          ['decrypt'],
        ),
      ).rejects.toThrow();
    }

    // AuditEntries recorded DENIED for clinician2, KEY_REVOKE, and KEY_ROTATE, and verify cleanly
    const { entries } = await acmeAdmin.listAuditEntries();
    expect(
      entries.filter((e) => e.action === 'DENIED' && e.actorMemberId === clinician2Summary.id)
        .length,
    ).toBeGreaterThanOrEqual(4);
    expect(
      entries.some((e) => e.action === 'KEY_REVOKE' && e.targetId === clinician2Summary.id),
    ).toBe(true);
    expect(entries.some((e) => e.action === 'KEY_ROTATE' && e.targetId === acme.tenant.id)).toBe(
      true,
    );

    const verification = await acmeAdmin.verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.chainValid).toBe(true);
    expect(verification.checkpointValid).toBe(true);
  });
});
