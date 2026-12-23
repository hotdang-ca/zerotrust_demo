import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  LocalKmsBackend,
  LocalTenantIdpVerifier,
  buildKeyAccessApp,
  signTenantIdpToken,
} from '@zerotrust/kms-proxy';
import { ZeroTrustClient, unwrapRecordDek } from '@zerotrust/sdk';
import { buildApp, createDbPools, runMigrations, type DbPools } from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

const VENDOR_JWT_SECRET = 'vendor-jwt-secret-hyok-03-distinct';
const TENANT_IDP_SECRET = 'maple-health-idp-secret-hyok-03-distinct';

describe('HYOK Ticket 03: kill-switch, Vault Key epoch rotation forward secrecy, and full-Tenant CryptoShredding', () => {
  let pools: DbPools;
  let vendorApp: FastifyInstance;
  let vendorBaseUrl: string;
  let kmsApp: FastifyInstance;
  let kmsBaseUrl: string;
  let checkpointDir: string;

  beforeAll(async () => {
    await runMigrations();
    pools = createDbPools();
    checkpointDir = mkdtempSync(join(tmpdir(), 'zerotrust-hyok-03-'));
    vendorApp = buildApp({
      appPool: pools.appPool,
      adminPool: pools.adminPool,
      jwtSecret: VENDOR_JWT_SECRET,
      checkpointFilePath: join(checkpointDir, 'checkpoints.ndjson'),
      demoMode: true,
    });
    vendorBaseUrl = await vendorApp.listen({ port: 0, host: '127.0.0.1' });

    kmsApp = buildKeyAccessApp({
      backend: new LocalKmsBackend(),
      tokenVerifier: new LocalTenantIdpVerifier(TENANT_IDP_SECRET),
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
    rmSync(checkpointDir, { recursive: true, force: true });
  });

  async function onboardMapleHyokTenant(kmsEndpoint = kmsBaseUrl) {
    const tenantId = randomUUID();
    const keyUri = `local://maple-health/${tenantId}/tenant-master-key-v1`;
    const onboardingToken = signTenantIdpToken(
      {
        sub: 'maple-onboarding-rh',
        tenantId,
        email: 'clinician1@maplehealth.ca',
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );

    const onboarded = await ZeroTrustClient.onboardTenant(vendorBaseUrl, {
      tenantId,
      tenantName: 'Maple Health Authority',
      keyProviderKind: 'tenant-kms',
      kms: {
        kmsEndpoint,
        kmsKeyUri: keyUri,
        tenantIdpToken: onboardingToken,
      },
      admin: { email: 'admin@maplehealth.ca', password: 'MapleAdminPassword!1' },
      recordHolder: { email: 'clinician1@maplehealth.ca', password: 'MapleClinicianPassword!1' },
    });

    const clinician1IdpToken = signTenantIdpToken(
      {
        sub: onboarded.recordHolder.id,
        tenantId,
        email: onboarded.recordHolder.email,
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );

    const adminIdpToken = signTenantIdpToken(
      {
        sub: onboarded.admin.id,
        tenantId,
        email: onboarded.admin.email,
        roleCapability: 'TenantAdmin',
        securityAdmin: true,
      },
      TENANT_IDP_SECRET,
    );

    const [admin, clinician1] = await Promise.all([
      ZeroTrustClient.login(vendorBaseUrl, 'admin@maplehealth.ca', 'MapleAdminPassword!1'),
      ZeroTrustClient.login(
        vendorBaseUrl,
        'clinician1@maplehealth.ca',
        'MapleClinicianPassword!1',
        { tenantIdpToken: clinician1IdpToken },
      ),
    ]);

    return { tenantId, keyUri, onboarded, admin, clinician1, adminIdpToken, clinician1IdpToken };
  }

  async function provisionHyokRecordHolder(
    admin: ZeroTrustClient,
    tenantId: string,
    email: string,
    password: string,
  ) {
    const member = await admin.createMember({
      email,
      password,
      roleCapability: 'RecordHolder',
    });
    const idpToken = signTenantIdpToken(
      {
        sub: member.id,
        tenantId,
        email: member.email,
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );
    const client = await ZeroTrustClient.login(vendorBaseUrl, member.email, password, {
      tenantIdpToken: idpToken,
    });
    return { member, client, idpToken };
  }

  it('HYOK Forward Secrecy Proof: revoking a RecordHolder and rotating the Vault Key to epoch v+1 via KeyAccessService re-wraps all active DEKs, deletes epoch v1 slot, clears rotation_required, logs KEY_ROTATE, and blocks a cached v1 Vault Bundle from unwrapping v2 DEKs', async () => {
    const { tenantId, admin, clinician1 } = await onboardMapleHyokTenant();

    const employee = await admin.createEmployee({
      employeeCode: 'MAPLE-FS-01',
      fullName: 'Marc-Antoine Roy',
    });

    const record1 = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Pre-rotation clinical intake',
        notes: 'Confidential notes created under epoch 1',
        riskLevel: 'moderate',
      },
    });
    expect(record1.vaultKeyEpoch).toBe(1);

    // Provision a second RecordHolder who caches the v1 Vault Bundle in memory before revocation
    const { member: clinician2Summary, client: clinician2 } = await provisionHyokRecordHolder(
      admin,
      tenantId,
      'clinician2@maplehealth.ca',
      'MapleClinicianPassword!2',
    );

    // Exfiltrated / cached v1 Vault Bundle held in memory by clinician2 before revocation
    const cachedV1Bundle = await clinician2.fetchAndUnwrapVaultBundle();
    expect(cachedV1Bundle.epoch).toBe(1);

    // Confirm clinician2 can read record1 before revocation
    expect((await clinician2.getHealthRecord(record1.id)).versions[0]!.payload.summary).toBe(
      'Pre-rotation clinical intake',
    );

    // TenantAdmin deactivates clinician2 -> sets rotation_required = true and logs KEY_REVOKE
    await admin.deactivateMember(clinician2Summary.id);

    const contextBeforeRotate = await clinician1.getVaultRotationContext();
    expect(contextBeforeRotate.currentEpoch).toBe(1);
    expect(contextBeforeRotate.rotationRequired).toBe(true);
    expect(contextBeforeRotate.keyProviderKind).toBe('tenant-kms');
    expect(contextBeforeRotate.recordsToRewrap.map((r) => r.id)).toEqual([record1.id]);

    // Active RecordHolder rotates Vault Key from epoch 1 -> epoch 2 via KeyAccessService
    const rotation = await clinician1.rotateVaultKey();
    expect(rotation.epoch).toBe(2);
    expect(rotation.rotationRequired).toBe(false);
    expect(rotation.rewrappedRecordCount).toBe(1);
    expect(rotation.recoveryShares).toEqual([]);

    // PostgreSQL state: only epoch 2 is_kms_slot row remains; rotation_required is cleared
    const { rows: vaultKeyRows } = await pools.adminPool.query<{
      epoch: number;
      member_id: string | null;
      is_recovery_slot: boolean;
      is_kms_slot: boolean;
    }>(
      `SELECT epoch, member_id, is_recovery_slot, is_kms_slot
       FROM tenant_vault_keys
       WHERE tenant_id = $1`,
      [tenantId],
    );
    expect(vaultKeyRows).toEqual([
      {
        epoch: 2,
        member_id: null,
        is_recovery_slot: false,
        is_kms_slot: true,
      },
    ]);

    const { rows: tenantRows } = await pools.adminPool.query<{
      current_vault_epoch: number;
      rotation_required: boolean;
    }>(`SELECT current_vault_epoch, rotation_required FROM tenants WHERE id = $1`, [tenantId]);
    expect(tenantRows).toEqual([{ current_vault_epoch: 2, rotation_required: false }]);

    // Active RecordHolder can still decrypt record1 (now epoch 2) and create a new epoch-2 record
    const decryptedAfterRotate = await clinician1.getHealthRecord(record1.id);
    expect(decryptedAfterRotate.vaultKeyEpoch).toBe(2);
    expect(decryptedAfterRotate.versions[0]!.payload.notes).toBe(
      'Confidential notes created under epoch 1',
    );

    const record2 = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Post-rotation clinical update',
        notes: 'Confidential notes created under epoch 2',
        riskLevel: 'low',
      },
    });
    expect(record2.vaultKeyEpoch).toBe(2);

    // Forward Secrecy Proof against a raw SQL dump of health_records:
    // Revoked clinician2's cached v1 Vault Bundle CANNOT unwrap any v2 wrapped_dek
    const { rows: dumpedRecords } = await pools.adminPool.query<{
      id: string;
      wrapped_dek: string;
      vault_key_epoch: number;
    }>(
      `SELECT id, wrapped_dek, vault_key_epoch
       FROM health_records
       WHERE tenant_id = $1`,
      [tenantId],
    );
    expect(dumpedRecords).toHaveLength(2);
    for (const dumped of dumpedRecords) {
      expect(dumped.vault_key_epoch).toBe(2);
      await expect(
        unwrapRecordDek(
          dumped.wrapped_dek,
          cachedV1Bundle.vaultKeyBase64,
          tenantId,
          dumped.id,
          dumped.vault_key_epoch,
        ),
      ).rejects.toThrow();

      await expect(
        unwrapRecordDek(dumped.wrapped_dek, cachedV1Bundle.vaultKeyBase64, tenantId, dumped.id, 1),
      ).rejects.toThrow();
    }

    // KEY_ROTATE AuditEntry is recorded and the audit chain + checkpoint remain valid
    const auditResp = await admin.listAuditEntries();
    expect(
      auditResp.entries.some((e) => e.action === 'KEY_ROTATE' && e.outcome === 'ALLOWED'),
    ).toBe(true);
    const verification = await admin.verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.chainValid).toBe(true);
    expect(verification.checkpointValid).toBe(true);
  });

  it('enforces tenant-kms rotation payload validation, exact-set DEK rewrapping, and RecordHolder-only RBAC', async () => {
    const { admin, clinician1 } = await onboardMapleHyokTenant();

    const employee = await admin.createEmployee({
      employeeCode: 'MAPLE-VAL-01',
      fullName: 'Nadia Benali',
    });
    await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Validation baseline record',
        notes: 'Must be included in rewrappedRecords during rotation',
        riskLevel: 'low',
      },
    });

    // Non-RecordHolder cannot access rotation-context or rotate
    await expect(admin.getVaultRotationContext()).rejects.toMatchObject({ status: 403 });
    const adminRotateRes = await fetch(`${vendorBaseUrl}/keys/rotate`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${admin.session.token}`,
      },
      body: JSON.stringify({
        newEpoch: 2,
        kmsWrappedVaultBundle: '{"v":1}',
        rewrappedRecords: [],
      }),
    });
    expect(adminRotateRes.status).toBe(403);

    // Missing kmsWrappedVaultBundle -> 400
    const missingBundleRes = await fetch(`${vendorBaseUrl}/keys/rotate`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${clinician1.session.token}`,
      },
      body: JSON.stringify({
        newEpoch: 2,
        rewrappedRecords: [],
      }),
    });
    expect(missingBundleRes.status).toBe(400);

    // Epoch mismatch -> 409
    const epochMismatchRes = await fetch(`${vendorBaseUrl}/keys/rotate`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${clinician1.session.token}`,
      },
      body: JSON.stringify({
        newEpoch: 3,
        kmsWrappedVaultBundle: '{"v":1}',
        rewrappedRecords: [],
      }),
    });
    expect(epochMismatchRes.status).toBe(409);

    // Incomplete rewrappedRecords (omitting the active HealthRecord) -> 409
    const incompleteRecordsRes = await fetch(`${vendorBaseUrl}/keys/rotate`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${clinician1.session.token}`,
      },
      body: JSON.stringify({
        newEpoch: 2,
        kmsWrappedVaultBundle: '{"v":1}',
        rewrappedRecords: [],
      }),
    });
    expect(incompleteRecordsRes.status).toBe(409);
  });

  it('Instant HYOK Kill-Switch Proof: disabling TenantMasterKey immediately blocks decryption without modifying PostgreSQL and re-enabling restores it; revoking a Member in KeyAccessService immediately blocks their decryption while vendor session stays active', async () => {
    const { tenantId, keyUri, admin, clinician1, adminIdpToken } = await onboardMapleHyokTenant();

    const employee = await admin.createEmployee({
      employeeCode: 'MAPLE-KS-01',
      fullName: 'Sébastien Gagnon',
    });

    const created = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Kill-switch clinical note',
        notes: 'Sensitive workplace accommodation assessment',
        riskLevel: 'low',
      },
    });

    // Provision a second RecordHolder for independent KeyAccessService member revocation proof
    const { member: clinician2Summary, client: clinician2 } = await provisionHyokRecordHolder(
      admin,
      tenantId,
      'clinician2@maplehealth.ca',
      'MapleClinicianPassword!2',
    );

    // Both RecordHolders can decrypt before kill-switch
    expect((await clinician1.getHealthRecord(created.id)).versions[0]!.payload.summary).toBe(
      'Kill-switch clinical note',
    );
    expect((await clinician2.getHealthRecord(created.id)).versions[0]!.payload.summary).toBe(
      'Kill-switch clinical note',
    );

    // Snapshot PostgreSQL state before engaging the kill-switch
    const snapshotDb = async () => {
      const [tenants, vaultKeys, records] = await Promise.all([
        pools.adminPool.query(
          `SELECT id, current_vault_epoch, rotation_required, shredded_at FROM tenants WHERE id = $1`,
          [tenantId],
        ),
        pools.adminPool.query(
          `SELECT id, epoch, is_kms_slot, wrapped_vault_bundle FROM tenant_vault_keys WHERE tenant_id = $1`,
          [tenantId],
        ),
        pools.adminPool.query(
          `SELECT id, wrapped_dek, vault_key_epoch, shredded_at FROM health_records WHERE tenant_id = $1`,
          [tenantId],
        ),
      ]);
      return JSON.stringify({
        tenants: tenants.rows,
        vaultKeys: vaultKeys.rows,
        records: records.rows,
      });
    };
    const dbBeforeKillSwitch = await snapshotDb();

    // 1) Disable TenantMasterKey in KeyAccessService
    const disableRes = await fetch(`${kmsBaseUrl}/v1/policy/kill-switch`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminIdpToken}`,
      },
      body: JSON.stringify({ tenantId, keyUri, enabled: false }),
    });
    expect(disableRes.status).toBe(200);
    expect(await disableRes.json()).toMatchObject({ enabled: false, tenantId });

    // Decryption and record creation immediately fail for all RecordHolders
    await expect(clinician1.getHealthRecord(created.id)).rejects.toThrow(/403|disabled/i);
    await expect(clinician1.searchHealthRecordsByEmployee(employee.id)).rejects.toThrow(
      /403|disabled/i,
    );
    await expect(
      clinician1.createHealthRecord({
        employeeId: employee.id,
        payload: { summary: 'Blocked write', notes: 'Should not succeed' },
      }),
    ).rejects.toThrow(/403|disabled/i);

    // PostgreSQL was NOT modified by the kill-switch
    expect(await snapshotDb()).toBe(dbBeforeKillSwitch);

    // 2) Re-enable TenantMasterKey in KeyAccessService -> decryption immediately recovers
    const enableRes = await fetch(`${kmsBaseUrl}/v1/policy/kill-switch`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminIdpToken}`,
      },
      body: JSON.stringify({ tenantId, keyUri, enabled: true }),
    });
    expect(enableRes.status).toBe(200);
    expect(await enableRes.json()).toMatchObject({ enabled: true, tenantId });

    const recovered = await clinician1.getHealthRecord(created.id);
    expect(recovered.versions[0]!.payload.notes).toBe(
      'Sensitive workplace accommodation assessment',
    );

    // 3) Revoke clinician2 ONLY in KeyAccessService (leaving vendor DB & vendor JWT session active)
    const revokeRes = await fetch(`${kmsBaseUrl}/v1/policy/revoke-member`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminIdpToken}`,
      },
      body: JSON.stringify({ tenantId, memberId: clinician2Summary.id, revoked: true }),
    });
    expect(revokeRes.status).toBe(200);

    // clinician2's vendor session is still active on the vendor API
    const visibleMembers = await clinician2.listMembers();
    expect(visibleMembers.some((m) => m.id === clinician2Summary.id && m.active)).toBe(true);

    // Yet clinician2's decryption is immediately blocked by KeyAccessService
    await expect(clinician2.getHealthRecord(created.id)).rejects.toThrow(/403|revoked/i);

    // Meanwhile clinician1 is unaffected and can still decrypt
    expect((await clinician1.getHealthRecord(created.id)).versions[0]!.payload.summary).toBe(
      'Kill-switch clinical note',
    );
  });

  it('HYOK Full-Tenant CryptoShredding Proof: TenantAdmin shreds a tenant-kms Tenant without contacting KeyAccessService or Azure, destroying the KMS slot and all wrapped_dek values while keeping the AuditEntry chain and Ed25519 checkpoint valid', async () => {
    // Use a dedicated KeyAccessService instance that we shut down BEFORE calling POST /tenant/shred
    // to prove the vendor server never contacts KeyAccessService or Azure during shredding.
    const isolatedKmsApp = buildKeyAccessApp({
      backend: new LocalKmsBackend(),
      tokenVerifier: new LocalTenantIdpVerifier(TENANT_IDP_SECRET),
    });
    const isolatedKmsBaseUrl = await isolatedKmsApp.listen({ port: 0, host: '127.0.0.1' });

    try {
      const { tenantId, admin, clinician1 } = await onboardMapleHyokTenant(isolatedKmsBaseUrl);

      const employee = await admin.createEmployee({
        employeeCode: 'MAPLE-SHRED-01',
        fullName: 'Amélie Bouchard',
      });

      const rec1 = await clinician1.createHealthRecord({
        employeeId: employee.id,
        payload: {
          summary: 'Record one to shred',
          notes: 'Confidential mental-health note #1',
          riskLevel: 'low',
        },
      });
      const rec2 = await clinician1.createHealthRecord({
        employeeId: employee.id,
        payload: {
          summary: 'Record two to shred',
          notes: 'Confidential mental-health note #2',
          riskLevel: 'moderate',
        },
      });

      // Shut down KeyAccessService completely before triggering full-Tenant CryptoShredding
      await isolatedKmsApp.close();

      // Non-TenantAdmin cannot trigger full-Tenant CryptoShredding
      await expect(clinician1.shredTenant()).rejects.toMatchObject({ status: 403 });

      // TenantAdmin triggers POST /tenant/shred with KeyAccessService completely offline
      const shredResult = await admin.shredTenant();
      expect(shredResult.tenantId).toBe(tenantId);
      expect(shredResult.shreddedAt).toBeTruthy();
      expect(shredResult.destroyedVaultKeyCount).toBe(1);
      expect(shredResult.shreddedRecordCount).toBe(2);

      // KMS slot in tenant_vault_keys is destroyed
      const { rows: remainingKeys } = await pools.adminPool.query<{ id: string }>(
        `SELECT id FROM tenant_vault_keys WHERE tenant_id = $1`,
        [tenantId],
      );
      expect(remainingKeys).toHaveLength(0);

      // All wrapped_dek values are NULL and shredded_at is set on all HealthRecords
      const { rows: recordRows } = await pools.adminPool.query<{
        id: string;
        wrapped_dek: string | null;
        shredded_at: Date | null;
      }>(
        `SELECT id, wrapped_dek, shredded_at
         FROM health_records
         WHERE tenant_id = $1`,
        [tenantId],
      );
      expect(recordRows).toHaveLength(2);
      for (const row of recordRows) {
        expect(row.wrapped_dek).toBeNull();
        expect(row.shredded_at).not.toBeNull();
      }

      // Tenant is marked shredded and rotation_required is false
      const { rows: tenantRows } = await pools.adminPool.query<{
        shredded_at: Date | null;
        rotation_required: boolean;
      }>(`SELECT shredded_at, rotation_required FROM tenants WHERE id = $1`, [tenantId]);
      expect(tenantRows[0]!.shredded_at).not.toBeNull();
      expect(tenantRows[0]!.rotation_required).toBe(false);

      // RecordHolder can no longer fetch Vault Key, rotate, or decrypt shredded records
      await expect(clinician1.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 404 });
      await expect(clinician1.getVaultRotationContext()).rejects.toMatchObject({ status: 409 });
      await expect(clinician1.getHealthRecord(rec1.id)).rejects.toMatchObject({ status: 404 });
      await expect(clinician1.getHealthRecord(rec2.id)).rejects.toMatchObject({ status: 404 });

      // SHRED AuditEntry is logged and the AuditEntry hash chain + external Ed25519 checkpoint remain valid
      const auditResp = await admin.listAuditEntries();
      expect(
        auditResp.entries.some(
          (e) =>
            e.action === 'SHRED' &&
            e.targetType === 'Tenant' &&
            e.targetId === tenantId &&
            e.outcome === 'ALLOWED',
        ),
      ).toBe(true);
      expect(auditResp.latestCheckpoint).not.toBeNull();

      const verification = await admin.verifyAuditChain();
      expect(verification.valid).toBe(true);
      expect(verification.chainValid).toBe(true);
      expect(verification.checkpointValid).toBe(true);
      expect(verification.issues).toEqual([]);
    } finally {
      await isolatedKmsApp.close().catch(() => {});
    }
  });
});
