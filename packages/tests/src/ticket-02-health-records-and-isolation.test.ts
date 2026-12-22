import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  ZeroTrustClient,
  computeEmployeeBlindIndex,
  decryptHealthRecordVersion,
  unwrapRecordDek,
} from '@zerotrust/sdk';
import {
  buildApp,
  createDbPools,
  runMigrations,
  withTenantTransaction,
  type DbPools,
} from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

describe('Ticket 02: Encrypted HealthRecord lifecycle, blind Employee lookup, and cross-Tenant isolation', () => {
  let pools: DbPools;
  let app: FastifyInstance;
  let baseUrl: string;

  beforeAll(async () => {
    await runMigrations();
    pools = createDbPools();
    app = buildApp({ appPool: pools.appPool, jwtSecret: 'test-jwt-secret-for-ticket-02' });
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

  it('allows TenantAdmin to create and list Employees and RecordHolder to view the Employee directory', async () => {
    await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician@acme.test', password: 'AcmeClinicianPassword!1' },
    });

    const admin = await ZeroTrustClient.login(baseUrl, 'admin@acme.test', 'AcmeAdminPassword!1');
    const clinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@acme.test',
      'AcmeClinicianPassword!1',
    );

    const alice = await admin.createEmployee({
      employeeCode: 'EMP-001',
      fullName: 'Alice Rivera',
    });
    const bob = await admin.createEmployee({
      employeeCode: 'EMP-002',
      fullName: 'Bob Chen',
    });

    expect(alice.employeeCode).toBe('EMP-001');
    expect(alice.fullName).toBe('Alice Rivera');
    expect(alice.tenantId).toBe(admin.session.member.tenantId);

    const adminDirectory = await admin.listEmployees();
    expect(adminDirectory.map((e) => e.employeeCode)).toEqual(['EMP-001', 'EMP-002']);

    const clinicianDirectory = await clinician.listEmployees();
    expect(clinicianDirectory).toEqual(adminDirectory);

    // RecordHolder cannot create Employees (403)
    await expect(
      clinician.createEmployee({ employeeCode: 'EMP-003', fullName: 'Unauthorized Create' }),
    ).rejects.toMatchObject({ status: 403 });

    // Duplicate employeeCode in the same Tenant returns 409
    await expect(
      admin.createEmployee({ employeeCode: 'EMP-001', fullName: 'Duplicate Alice' }),
    ).rejects.toMatchObject({ status: 409 });
  });

  it('encrypts HealthRecords client-side with unique per-record DEKs, AAD binding, and HMAC blind indexes', async () => {
    const onboarded = await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician@acme.test', password: 'AcmeClinicianPassword!1' },
    });

    const admin = await ZeroTrustClient.login(baseUrl, 'admin@acme.test', 'AcmeAdminPassword!1');
    const clinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@acme.test',
      'AcmeClinicianPassword!1',
    );

    const alice = await admin.createEmployee({
      employeeCode: 'EMP-001',
      fullName: 'Alice Rivera',
    });

    const record1 = await clinician.createHealthRecord({
      employeeId: alice.id,
      payload: {
        summary: 'Initial anxiety intake',
        notes: 'Discussed sleep hygiene and CBT coping exercises.',
        riskLevel: 'low',
      },
    });

    const record2 = await clinician.createHealthRecord({
      employeeId: alice.id,
      payload: {
        summary: 'Follow-up counseling session',
        notes: 'Reported steady improvement after two weeks.',
        riskLevel: 'low',
      },
    });

    expect(record1.id).not.toBe(record2.id);
    expect(record1.vaultKeyEpoch).toBe(1);
    expect(record1.versions).toHaveLength(1);
    expect(record1.versions[0]!.versionNumber).toBe(1);
    expect(record1.versions[0]!.payload.summary).toBe('Initial anxiety intake');
    expect(record1.versions[0]!.payload.notes).toBe(
      'Discussed sleep hygiene and CBT coping exercises.',
    );

    // Same Employee produces the same keyed HMAC blind index, distinct per-record wrapped DEKs
    const expectedBlindIndex = await computeEmployeeBlindIndex(
      onboarded.vaultBundle.blindIndexKeyBase64,
      alice.id,
    );
    expect(record1.employeeBlindIndex).toBe(expectedBlindIndex);
    expect(record2.employeeBlindIndex).toBe(expectedBlindIndex);
    expect(record1.employeeBlindIndex).toMatch(/^[0-9a-f]{64}$/);

    const dbRecords = await pools.adminPool.query<{
      id: string;
      wrapped_dek: string;
      employee_blind_index: string;
    }>(
      'SELECT id, wrapped_dek, employee_blind_index FROM health_records WHERE id = ANY($1::uuid[])',
      [[record1.id, record2.id]],
    );
    expect(dbRecords.rows).toHaveLength(2);
    const row1 = dbRecords.rows.find((r) => r.id === record1.id)!;
    const row2 = dbRecords.rows.find((r) => r.id === record2.id)!;
    expect(row1.wrapped_dek).not.toBe(row2.wrapped_dek);

    // Unwrapping DEKs proves they are distinct 32-byte keys and AAD binds (tenantId, healthRecordId, version)
    const dek1 = await unwrapRecordDek(
      row1.wrapped_dek,
      onboarded.vaultBundle.vaultKeyBase64,
      onboarded.tenant.id,
      record1.id,
      1,
    );
    const dek2 = await unwrapRecordDek(
      row2.wrapped_dek,
      onboarded.vaultBundle.vaultKeyBase64,
      onboarded.tenant.id,
      record2.id,
      1,
    );
    expect(dek1).toHaveLength(32);
    expect(Buffer.from(dek1).equals(Buffer.from(dek2))).toBe(false);

    // Transplanting ciphertext across record ID, version number, or Tenant ID fails AAD verification
    const dbVersion1 = await pools.adminPool.query<{ ciphertext: string; iv: string }>(
      'SELECT ciphertext, iv FROM health_record_versions WHERE health_record_id = $1 AND version_number = 1',
      [record1.id],
    );
    const { ciphertext, iv } = dbVersion1.rows[0]!;

    await expect(
      decryptHealthRecordVersion(ciphertext, iv, dek1, onboarded.tenant.id, record2.id, 1),
    ).rejects.toThrow();
    await expect(
      decryptHealthRecordVersion(ciphertext, iv, dek1, onboarded.tenant.id, record1.id, 2),
    ).rejects.toThrow();
    await expect(
      decryptHealthRecordVersion(
        ciphertext,
        iv,
        dek1,
        '00000000-0000-0000-0000-000000000000',
        record1.id,
        1,
      ),
    ).rejects.toThrow();

    // TenantAdmin is rejected (403) from creating HealthRecords
    await expect(
      admin.createHealthRecord({
        employeeId: alice.id,
        payload: { summary: 'Unauthorized', notes: 'Should fail' },
      }),
    ).rejects.toMatchObject({ status: 403 });

    // Server rejects HealthRecord creation tagged with an inactive Vault Key epoch (409)
    const staleEpochResp = await fetch(`${baseUrl}/health-records`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${clinician.session.token}`,
      },
      body: JSON.stringify({
        id: globalThis.crypto.randomUUID(),
        employeeBlindIndex: expectedBlindIndex,
        wrappedDek: row1.wrapped_dek,
        vaultKeyEpoch: 99,
        ciphertext,
        iv,
      }),
    });
    expect(staleEpochResp.status).toBe(409);
  });

  it('searches HealthRecords via blind index, decrypts locally, and appends immutable HealthRecordVersions enforced by API and DB trigger', async () => {
    await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician@acme.test', password: 'AcmeClinicianPassword!1' },
    });

    const admin = await ZeroTrustClient.login(baseUrl, 'admin@acme.test', 'AcmeAdminPassword!1');
    const clinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@acme.test',
      'AcmeClinicianPassword!1',
    );

    const alice = await admin.createEmployee({
      employeeCode: 'EMP-001',
      fullName: 'Alice Rivera',
    });
    const bob = await admin.createEmployee({
      employeeCode: 'EMP-002',
      fullName: 'Bob Chen',
    });

    const aliceRecord = await clinician.createHealthRecord({
      employeeId: alice.id,
      payload: {
        summary: 'Intake v1',
        notes: 'Initial burnout assessment.',
        riskLevel: 'moderate',
      },
    });
    await clinician.createHealthRecord({
      employeeId: bob.id,
      payload: {
        summary: 'Bob intake',
        notes: 'Work-life balance coaching.',
        riskLevel: 'low',
      },
    });

    // Blind-index search returns only Alice's HealthRecords
    const aliceResults = await clinician.searchHealthRecordsByEmployee(alice.id);
    expect(aliceResults).toHaveLength(1);
    expect(aliceResults[0]!.id).toBe(aliceRecord.id);
    expect(aliceResults[0]!.versions[0]!.payload.summary).toBe('Intake v1');

    // Append immutable v2 and v3 without overwriting v1
    const updatedV2 = await clinician.appendHealthRecordVersion(aliceRecord.id, {
      summary: 'Follow-up v2',
      notes: 'Adjusted schedule and recommended weekly sessions.',
      riskLevel: 'low',
    });
    expect(updatedV2.versions.map((v) => v.versionNumber)).toEqual([1, 2]);
    expect(updatedV2.versions[0]!.payload.summary).toBe('Intake v1');
    expect(updatedV2.versions[1]!.payload.summary).toBe('Follow-up v2');

    const fetched = await clinician.getHealthRecord(aliceRecord.id);
    expect(fetched.versions.map((v) => v.versionNumber)).toEqual([1, 2]);
    expect(fetched.versions[0]!.payload.notes).toBe('Initial burnout assessment.');
    expect(fetched.versions[1]!.payload.notes).toBe(
      'Adjusted schedule and recommended weekly sessions.',
    );

    // API rejects stale/duplicate version number with 409 Conflict
    const staleVersionResp = await fetch(`${baseUrl}/health-records/${aliceRecord.id}/versions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${clinician.session.token}`,
      },
      body: JSON.stringify({
        versionNumber: 1,
        ciphertext: 'ZmFrZQ==',
        iv: 'ZmFrZQ==',
      }),
    });
    expect(staleVersionResp.status).toBe(409);

    // API exposes no UPDATE/PATCH endpoint for versions
    const patchResp = await fetch(
      `${baseUrl}/health-records/${aliceRecord.id}/versions/${fetched.versions[0]!.id}`,
      {
        method: 'PATCH',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${clinician.session.token}`,
        },
        body: JSON.stringify({ ciphertext: 'tampered' }),
      },
    );
    expect(patchResp.status).toBe(404);

    // Database immutability trigger blocks UPDATE and DELETE on health_record_versions
    await expect(
      pools.adminPool.query(
        `UPDATE health_record_versions SET ciphertext = 'tampered' WHERE id = $1`,
        [fetched.versions[0]!.id],
      ),
    ).rejects.toThrow(/immutable/i);

    await expect(
      pools.adminPool.query(`DELETE FROM health_record_versions WHERE id = $1`, [
        fetched.versions[0]!.id,
      ]),
    ).rejects.toThrow(/immutable/i);
  });

  it('Vendor DB Breach Proof: dumping all PostgreSQL tables reveals zero plaintext health data, secrets, or unblinded Employee links', async () => {
    const adminPassword = 'BreachTestAdminPassword!1';
    const clinicianPassword = 'BreachTestClinicianPassword!1';
    const sensitiveSummaryV1 = 'Severe panic disorder diagnosis';
    const sensitiveNotesV1 = 'Prescribed sertraline 50mg and weekly trauma-focused therapy.';
    const sensitiveSummaryV2 = 'Follow-up medication adjustment';
    const sensitiveNotesV2 = 'Reduced nocturnal panic attacks; continuing therapy plan.';

    const onboarded = await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: adminPassword },
      recordHolder: { email: 'clinician@acme.test', password: clinicianPassword },
    });

    const admin = await ZeroTrustClient.login(baseUrl, 'admin@acme.test', adminPassword);
    const clinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@acme.test',
      clinicianPassword,
    );

    const alice = await admin.createEmployee({
      employeeCode: 'EMP-SECRET-777',
      fullName: 'Alice Confidential Rivera',
    });

    const record = await clinician.createHealthRecord({
      employeeId: alice.id,
      payload: {
        summary: sensitiveSummaryV1,
        notes: sensitiveNotesV1,
        riskLevel: 'high',
      },
    });
    await clinician.appendHealthRecordVersion(record.id, {
      summary: sensitiveSummaryV2,
      notes: sensitiveNotesV2,
      riskLevel: 'moderate',
    });

    // Dump every table in PostgreSQL as a compromised vendor/DBA
    const [
      tenantsDump,
      rolesDump,
      membersDump,
      employeesDump,
      vaultKeysDump,
      healthRecordsDump,
      versionsDump,
      auditDump,
    ] = await Promise.all([
      pools.adminPool.query('SELECT * FROM tenants'),
      pools.adminPool.query('SELECT * FROM roles'),
      pools.adminPool.query<{ encrypted_private_key: string }>('SELECT * FROM members'),
      pools.adminPool.query('SELECT * FROM employees'),
      pools.adminPool.query('SELECT * FROM tenant_vault_keys'),
      pools.adminPool.query<{ id: string; wrapped_dek: string; employee_blind_index: string }>(
        'SELECT * FROM health_records',
      ),
      pools.adminPool.query('SELECT * FROM health_record_versions'),
      pools.adminPool.query('SELECT * FROM audit_entries'),
    ]);

    const fullDbDump = JSON.stringify({
      tenants: tenantsDump.rows,
      roles: rolesDump.rows,
      members: membersDump.rows,
      employees: employeesDump.rows,
      tenant_vault_keys: vaultKeysDump.rows,
      health_records: healthRecordsDump.rows,
      health_record_versions: versionsDump.rows,
      audit_entries: auditDump.rows,
    });

    // Unwrap DEK locally to verify the raw DEK never appears in storage either
    const rawDek = await unwrapRecordDek(
      healthRecordsDump.rows[0]!.wrapped_dek,
      onboarded.vaultBundle.vaultKeyBase64,
      onboarded.tenant.id,
      record.id,
      1,
    );
    const rawDekBase64 = Buffer.from(rawDek).toString('base64');

    // 1. Zero plaintext HealthRecord content anywhere in PostgreSQL
    expect(fullDbDump).not.toContain(sensitiveSummaryV1);
    expect(fullDbDump).not.toContain(sensitiveNotesV1);
    expect(fullDbDump).not.toContain(sensitiveSummaryV2);
    expect(fullDbDump).not.toContain(sensitiveNotesV2);
    expect(fullDbDump).not.toContain('sertraline');
    expect(fullDbDump).not.toContain('panic');

    // 2. Zero raw passwords or unwrapped symmetric/HMAC keys anywhere in PostgreSQL
    expect(fullDbDump).not.toContain(adminPassword);
    expect(fullDbDump).not.toContain(clinicianPassword);
    expect(fullDbDump).not.toContain(onboarded.vaultBundle.vaultKeyBase64);
    expect(fullDbDump).not.toContain(onboarded.vaultBundle.blindIndexKeyBase64);
    expect(fullDbDump).not.toContain(rawDekBase64);

    // 3. Stored private keys cannot be imported as plaintext PKCS#8
    for (const row of membersDump.rows) {
      await expect(
        globalThis.crypto.subtle.importKey(
          'pkcs8',
          Buffer.from(row.encrypted_private_key, 'base64'),
          { name: 'RSA-OAEP', hash: 'SHA-256' },
          false,
          ['decrypt'],
        ),
      ).rejects.toThrow();
    }

    // 4. Zero unblinded Employee-to-HealthRecord links in health_records or health_record_versions
    const recordsAndVersionsDump = JSON.stringify({
      health_records: healthRecordsDump.rows,
      health_record_versions: versionsDump.rows,
    }).toLowerCase();

    expect(recordsAndVersionsDump).not.toContain(alice.id.toLowerCase());
    expect(recordsAndVersionsDump).not.toContain(alice.employeeCode.toLowerCase());
    expect(recordsAndVersionsDump).not.toContain(alice.fullName.toLowerCase());
    expect(healthRecordsDump.rows[0]!.employee_blind_index).toMatch(/^[0-9a-f]{64}$/);

    // Schema itself has no plaintext employee_id foreign key column on health_records
    const columns = await pools.adminPool.query<{ column_name: string }>(
      `SELECT column_name
       FROM information_schema.columns
       WHERE table_schema = 'public' AND table_name = 'health_records'`,
    );
    expect(columns.rows.map((c) => c.column_name)).not.toContain('employee_id');
  });

  it('Cross-Tenant Isolation Proof: Tenant B is blocked by API and RLS and cannot decrypt Tenant A ciphertext or wrapped DEK', async () => {
    const tenantA = await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician@acme.test', password: 'AcmeClinicianPassword!1' },
    });
    const tenantB = await ZeroTrustClient.onboardTenant(baseUrl, {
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
      employeeCode: 'EMP-001',
      fullName: 'Alice Acme',
    });
    const globexEmployee = await globexAdmin.createEmployee({
      employeeCode: 'EMP-001',
      fullName: 'Grace Globex',
    });

    const acmeRecord = await acmeClinician.createHealthRecord({
      employeeId: acmeEmployee.id,
      payload: {
        summary: 'Acme confidential therapy note',
        notes: 'Strictly belongs to Tenant A.',
        riskLevel: 'moderate',
      },
    });
    const globexRecord = await globexClinician.createHealthRecord({
      employeeId: globexEmployee.id,
      payload: {
        summary: 'Globex therapy note',
        notes: 'Belongs to Tenant B.',
        riskLevel: 'low',
      },
    });

    // 1. API isolation: Tenant B's RecordHolder cannot list Tenant A's Employees or read/version/search Tenant A's HealthRecords
    const globexEmployees = await globexClinician.listEmployees();
    expect(globexEmployees.map((e) => e.id)).toEqual([globexEmployee.id]);

    await expect(globexClinician.getHealthRecord(acmeRecord.id)).rejects.toMatchObject({
      status: 404,
    });

    await expect(
      globexClinician.appendHealthRecordVersion(acmeRecord.id, {
        summary: 'Cross-tenant hijack attempt',
        notes: 'Must fail',
      }),
    ).rejects.toMatchObject({ status: 404 });

    // Even if Tenant B knows Tenant A's exact blind index value, API + RLS returns zero records
    const rawCrossTenantSearch = await fetch(
      `${baseUrl}/health-records?blindIndex=${encodeURIComponent(acmeRecord.employeeBlindIndex)}`,
      {
        headers: { authorization: `Bearer ${globexClinician.session.token}` },
      },
    );
    expect(rawCrossTenantSearch.status).toBe(200);
    const rawSearchBody = (await rawCrossTenantSearch.json()) as { records: unknown[] };
    expect(rawSearchBody.records).toEqual([]);

    // 2. PostgreSQL RLS isolation: app_user scoped to Tenant B sees zero Tenant A rows
    const rlsCheck = await withTenantTransaction(
      pools.appPool,
      tenantB.tenant.id,
      async (client) => {
        const emps = await client.query<{ id: string }>('SELECT id FROM employees');
        const recs = await client.query<{ id: string }>('SELECT id FROM health_records');
        const vers = await client.query<{ health_record_id: string }>(
          'SELECT health_record_id FROM health_record_versions',
        );
        return { emps: emps.rows, recs: recs.rows, vers: vers.rows };
      },
    );
    expect(rlsCheck.emps.map((e) => e.id)).toEqual([globexEmployee.id]);
    expect(rlsCheck.recs.map((r) => r.id)).toEqual([globexRecord.id]);
    expect(rlsCheck.vers.every((v) => v.health_record_id === globexRecord.id)).toBe(true);

    // 3. Cryptographic isolation: extracting Tenant A's raw ciphertext and wrapped DEK via privileged SQL
    // proves Tenant B's Vault Key cannot unwrap Tenant A's DEK or decrypt Tenant A's ciphertext
    const stolenRecord = await pools.adminPool.query<{
      wrapped_dek: string;
      vault_key_epoch: number;
    }>('SELECT wrapped_dek, vault_key_epoch FROM health_records WHERE id = $1', [acmeRecord.id]);
    const stolenVersion = await pools.adminPool.query<{
      ciphertext: string;
      iv: string;
    }>(
      'SELECT ciphertext, iv FROM health_record_versions WHERE health_record_id = $1 AND version_number = 1',
      [acmeRecord.id],
    );

    const globexVaultBundle = await globexClinician.fetchAndUnwrapVaultBundle();

    await expect(
      unwrapRecordDek(
        stolenRecord.rows[0]!.wrapped_dek,
        globexVaultBundle.vaultKeyBase64,
        tenantA.tenant.id,
        acmeRecord.id,
        stolenRecord.rows[0]!.vault_key_epoch,
      ),
    ).rejects.toThrow();

    await expect(
      unwrapRecordDek(
        stolenRecord.rows[0]!.wrapped_dek,
        globexVaultBundle.vaultKeyBase64,
        tenantB.tenant.id,
        acmeRecord.id,
        stolenRecord.rows[0]!.vault_key_epoch,
      ),
    ).rejects.toThrow();

    await expect(
      decryptHealthRecordVersion(
        stolenVersion.rows[0]!.ciphertext,
        stolenVersion.rows[0]!.iv,
        Buffer.from(globexVaultBundle.vaultKeyBase64, 'base64'),
        tenantA.tenant.id,
        acmeRecord.id,
        1,
      ),
    ).rejects.toThrow();
  });
});
