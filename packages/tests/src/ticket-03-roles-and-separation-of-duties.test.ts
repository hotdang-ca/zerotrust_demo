import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { ZeroTrustClient } from '@zerotrust/sdk';
import { buildApp, createDbPools, runMigrations, type DbPools } from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

describe('Ticket 03: Role management, custom Role display names, and separation-of-duties enforcement', () => {
  let pools: DbPools;
  let app: FastifyInstance;
  let baseUrl: string;

  beforeAll(async () => {
    await runMigrations();
    pools = createDbPools();
    app = buildApp({ appPool: pools.appPool, jwtSecret: 'test-jwt-secret-for-ticket-03' });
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
  });

  it('allows TenantAdmin to list Roles and customize Role display names without altering capabilities', async () => {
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

    const initialRoles = await acmeAdmin.listRoles();
    expect(initialRoles).toHaveLength(3);
    const recordHolderRole = initialRoles.find((r) => r.capability === 'RecordHolder')!;
    expect(recordHolderRole.displayName).toBe('RecordHolder');

    // TenantAdmin renames RecordHolder to "Clinical Counselor"
    const renamed = await acmeAdmin.renameRole(recordHolderRole.id, 'Clinical Counselor');
    expect(renamed.id).toBe(recordHolderRole.id);
    expect(renamed.capability).toBe('RecordHolder');
    expect(renamed.displayName).toBe('Clinical Counselor');

    // Re-listing shows the customized display name; Globex's Role is untouched
    const updatedRoles = await acmeAdmin.listRoles();
    expect(updatedRoles.find((r) => r.capability === 'RecordHolder')?.displayName).toBe(
      'Clinical Counselor',
    );

    // Underlying capability is unchanged: clinician logs in with new display name and still unwraps Vault Bundle
    const clinicianRelogin = await ZeroTrustClient.login(
      baseUrl,
      'clinician@acme.test',
      'AcmeClinicianPassword!1',
    );
    expect(clinicianRelogin.session.member.roleCapability).toBe('RecordHolder');
    expect(clinicianRelogin.session.member.roleDisplayName).toBe('Clinical Counselor');
    const bundle = await clinicianRelogin.fetchAndUnwrapVaultBundle();
    expect(bundle.vaultKeyBase64).toBe(acme.vaultBundle.vaultKeyBase64);

    // RecordHolder receives 403 Forbidden when attempting to rename a Role
    await expect(
      acmeClinician.renameRole(recordHolderRole.id, 'Hijacked Role'),
    ).rejects.toMatchObject({ status: 403 });

    // Cross-Tenant Role rename is blocked by RLS (404)
    const globexRecordHolderRole = globex.roles.find((r) => r.capability === 'RecordHolder')!;
    await expect(
      acmeAdmin.renameRole(globexRecordHolderRole.id, 'Cross Tenant Rename'),
    ).rejects.toMatchObject({ status: 404 });
  });

  it('allows TenantAdmin to provision Members and assign Roles, TenantManager to list Members, and blocks non-admins from management', async () => {
    await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician@acme.test', password: 'AcmeClinicianPassword!1' },
    });

    await ZeroTrustClient.onboardTenant(baseUrl, {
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

    const roles = await acmeAdmin.listRoles();
    const recordHolderRole = roles.find((r) => r.capability === 'RecordHolder')!;
    await acmeAdmin.renameRole(recordHolderRole.id, 'Clinical Counselor');

    // TenantAdmin provisions a TenantManager and a second RecordHolder
    const managerCreated = await acmeAdmin.createMember({
      email: 'manager@acme.test',
      password: 'AcmeManagerPassword!1',
      roleCapability: 'TenantManager',
    });
    expect(managerCreated.email).toBe('manager@acme.test');
    expect(managerCreated.roleCapability).toBe('TenantManager');
    expect(managerCreated.roleDisplayName).toBe('TenantManager');
    expect(managerCreated.active).toBe(true);

    const secondClinicianCreated = await acmeAdmin.createMember({
      email: 'clinician2@acme.test',
      password: 'AcmeClinician2Password!1',
      roleCapability: 'RecordHolder',
    });
    expect(secondClinicianCreated.roleCapability).toBe('RecordHolder');
    expect(secondClinicianCreated.roleDisplayName).toBe('Clinical Counselor');

    // Duplicate email is rejected with 409
    await expect(
      acmeAdmin.createMember({
        email: 'manager@acme.test',
        password: 'AnotherPassword!1',
        roleCapability: 'TenantManager',
      }),
    ).rejects.toMatchObject({ status: 409 });

    // Newly provisioned TenantManager can authenticate and list Members in Acme only
    const acmeManager = await ZeroTrustClient.login(
      baseUrl,
      'manager@acme.test',
      'AcmeManagerPassword!1',
    );
    const adminMembers = await acmeAdmin.listMembers();
    const managerMembers = await acmeManager.listMembers();
    expect(adminMembers.map((m) => m.email)).toEqual([
      'admin@acme.test',
      'clinician2@acme.test',
      'clinician@acme.test',
      'manager@acme.test',
    ]);
    expect(managerMembers).toEqual(adminMembers);
    expect(managerMembers.every((m) => m.tenantId === acmeAdmin.session.member.tenantId)).toBe(
      true,
    );

    // TenantAdmin can reassign a Member's Role
    const promoted = await acmeAdmin.assignMemberRole(managerCreated.id, 'TenantAdmin');
    expect(promoted.roleCapability).toBe('TenantAdmin');
    const restored = await acmeAdmin.assignMemberRole(managerCreated.id, 'TenantManager');
    expect(restored.roleCapability).toBe('TenantManager');

    // TenantManager and RecordHolder receive 403 on Role renaming and Member management
    for (const nonAdmin of [acmeManager, acmeClinician]) {
      await expect(nonAdmin.renameRole(recordHolderRole.id, 'Unauthorized')).rejects.toMatchObject({
        status: 403,
      });
      await expect(
        nonAdmin.createMember({
          email: 'rogue@acme.test',
          password: 'RoguePassword!1',
          roleCapability: 'TenantManager',
        }),
      ).rejects.toMatchObject({ status: 403 });
      await expect(
        nonAdmin.assignMemberRole(managerCreated.id, 'RecordHolder'),
      ).rejects.toMatchObject({ status: 403 });
    }
  });

  it('enforces separation of duties: TenantAdmin and TenantManager receive 403 on HealthRecord/vault endpoints (and Employee endpoints for TenantManager) and hold zero wrapped Vault Keys', async () => {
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
    const acmeClinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@acme.test',
      'AcmeClinicianPassword!1',
    );

    const managerSummary = await acmeAdmin.createMember({
      email: 'manager@acme.test',
      password: 'AcmeManagerPassword!1',
      roleCapability: 'TenantManager',
    });
    const acmeManager = await ZeroTrustClient.login(
      baseUrl,
      'manager@acme.test',
      'AcmeManagerPassword!1',
    );

    const employee = await acmeAdmin.createEmployee({
      employeeCode: 'EMP-100',
      fullName: 'Jordan Lee',
    });
    const record = await acmeClinician.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Initial intake',
        notes: 'Strictly confidential mental-health evaluation',
        riskLevel: 'moderate',
      },
    });

    // TenantManager can list Members, but receives 403 on Employee endpoints
    const members = await acmeManager.listMembers();
    expect(members.length).toBe(3);
    await expect(acmeManager.listEmployees()).rejects.toMatchObject({ status: 403 });
    await expect(
      acmeManager.createEmployee({ employeeCode: 'EMP-101', fullName: 'Blocked Employee' }),
    ).rejects.toMatchObject({ status: 403 });

    // Both TenantAdmin and TenantManager receive 403 on all HealthRecord and key-vault endpoints
    for (const actor of [acmeAdmin, acmeManager]) {
      await expect(actor.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 403 });

      const headers = {
        authorization: `Bearer ${actor.session.token}`,
        'content-type': 'application/json',
      };

      const createRes = await fetch(`${baseUrl}/health-records`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          id: globalThis.crypto.randomUUID(),
          employeeBlindIndex: record.employeeBlindIndex,
          wrappedDek: 'forged',
          vaultKeyEpoch: 1,
          ciphertext: 'forged',
          iv: 'forged',
        }),
      });
      expect(createRes.status).toBe(403);

      const searchRes = await fetch(
        `${baseUrl}/health-records?blindIndex=${encodeURIComponent(record.employeeBlindIndex)}`,
        { method: 'GET', headers },
      );
      expect(searchRes.status).toBe(403);

      const getRes = await fetch(`${baseUrl}/health-records/${encodeURIComponent(record.id)}`, {
        method: 'GET',
        headers,
      });
      expect(getRes.status).toBe(403);

      const versionRes = await fetch(
        `${baseUrl}/health-records/${encodeURIComponent(record.id)}/versions`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            versionNumber: 2,
            ciphertext: 'forged',
            iv: 'forged',
          }),
        },
      );
      expect(versionRes.status).toBe(403);
    }

    // Verify in PostgreSQL that TenantAdmin and TenantManager hold zero wrapped Vault Keys
    const { rows: nonHolderVaultKeys } = await pools.adminPool.query<{ member_id: string }>(
      `SELECT member_id
       FROM tenant_vault_keys
       WHERE tenant_id = $1
         AND member_id = ANY($2::uuid[])`,
      [acme.tenant.id, [acme.admin.id, managerSummary.id]],
    );
    expect(nonHolderVaultKeys).toHaveLength(0);
  });

  it('allows an existing RecordHolder to cryptographically grant Vault Key access to a newly appointed RecordHolder without TenantAdmin touching keys', async () => {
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
      employeeCode: 'EMP-200',
      fullName: 'Morgan Patel',
    });

    // Existing RecordHolder creates a HealthRecord BEFORE the second RecordHolder is provisioned
    const existingRecord = await clinician1.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Pre-grant clinical session',
        notes: 'Anxiety management plan established prior to second clinician onboarding',
        riskLevel: 'low',
      },
    });

    // TenantAdmin provisions a second RecordHolder and a TenantManager (never touching Vault Keys)
    const clinician2Summary = await acmeAdmin.createMember({
      email: 'clinician2@acme.test',
      password: 'AcmeClinician2Password!1',
      roleCapability: 'RecordHolder',
    });
    const managerSummary = await acmeAdmin.createMember({
      email: 'manager@acme.test',
      password: 'AcmeManagerPassword!1',
      roleCapability: 'TenantManager',
    });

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

    // Before grant, clinician2 has no wrapped Vault Key yet (404) and cannot forge a grant (403)
    await expect(clinician2.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({ status: 404 });
    const unprovisionedGrantRes = await fetch(`${baseUrl}/keys/grant`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${clinician2.session.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        targetMemberId: clinician2Summary.id,
        epoch: 1,
        wrappedVaultBundle: 'poisoned-bundle',
      }),
    });
    expect(unprovisionedGrantRes.status).toBe(403);

    // TenantAdmin and TenantManager receive 403 on POST /keys/grant
    for (const nonHolder of [acmeAdmin, manager]) {
      const res = await fetch(`${baseUrl}/keys/grant`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${nonHolder.session.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          targetMemberId: clinician2Summary.id,
          epoch: 1,
          wrappedVaultBundle: 'forged-bundle',
        }),
      });
      expect(res.status).toBe(403);
    }

    // RecordHolder cannot grant Vault Key to a TenantAdmin or TenantManager
    await expect(clinician1.grantVaultKey(acme.admin.id)).rejects.toMatchObject({ status: 409 });
    await expect(clinician1.grantVaultKey(managerSummary.id)).rejects.toMatchObject({
      status: 409,
    });

    // Existing RecordHolder wraps active Vault Bundle with clinician2's public key on the client
    const grantResult = await clinician1.grantVaultKey(clinician2Summary.id);
    expect(grantResult).toEqual({ memberId: clinician2Summary.id, epoch: 1 });

    // Duplicate grant for the same epoch is rejected with 409
    await expect(clinician1.grantVaultKey(clinician2Summary.id)).rejects.toMatchObject({
      status: 409,
    });

    // Newly granted RecordHolder can decrypt the pre-existing HealthRecord via blind Employee lookup
    const foundByClinician2 = await clinician2.searchHealthRecordsByEmployee(employee.id);
    expect(foundByClinician2).toHaveLength(1);
    expect(foundByClinician2[0]!.id).toBe(existingRecord.id);
    expect(foundByClinician2[0]!.versions[0]!.payload).toEqual({
      summary: 'Pre-grant clinical session',
      notes: 'Anxiety management plan established prior to second clinician onboarding',
      riskLevel: 'low',
    });

    // Newly granted RecordHolder can create a new HealthRecord that clinician1 can also decrypt
    const newRecord = await clinician2.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: 'Post-grant follow-up',
        notes: 'Continued progress recorded by second counselor',
        riskLevel: 'low',
      },
    });
    const decryptedByClinician1 = await clinician1.getHealthRecord(newRecord.id);
    expect(decryptedByClinician1.versions[0]!.payload).toEqual({
      summary: 'Post-grant follow-up',
      notes: 'Continued progress recorded by second counselor',
      riskLevel: 'low',
    });

    // Verify PostgreSQL: TenantAdmin still has zero wrapped Vault Keys, and no raw Vault Key is stored
    const { rows: allVaultKeys } = await pools.adminPool.query<{
      member_id: string | null;
      is_recovery_slot: boolean;
      wrapped_vault_bundle: string;
    }>(
      `SELECT member_id, is_recovery_slot, wrapped_vault_bundle
       FROM tenant_vault_keys
       WHERE tenant_id = $1`,
      [acme.tenant.id],
    );
    expect(allVaultKeys).toHaveLength(3); // clinician1 + clinician2 + recovery slot
    expect(allVaultKeys.some((row) => row.member_id === acme.admin.id)).toBe(false);
    expect(allVaultKeys.some((row) => row.member_id === managerSummary.id)).toBe(false);
    for (const row of allVaultKeys) {
      expect(row.wrapped_vault_bundle).not.toContain(acme.vaultBundle.vaultKeyBase64);
      expect(row.wrapped_vault_bundle).not.toContain(acme.vaultBundle.blindIndexKeyBase64);
    }
  });
});
