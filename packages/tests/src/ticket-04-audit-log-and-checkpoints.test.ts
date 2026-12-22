import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { ZeroTrustClient } from '@zerotrust/sdk';
import {
  buildApp,
  createDbPools,
  runMigrations,
  withTenantTransaction,
  type DbPools,
} from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

describe('Ticket 04: Tamper-evident AuditEntry hash chain and external Ed25519 checkpoints', () => {
  let pools: DbPools;
  let app: FastifyInstance;
  let baseUrl: string;
  let checkpointDir: string;
  let checkpointFilePath: string;

  beforeAll(async () => {
    await runMigrations();
    pools = createDbPools();
    checkpointDir = mkdtempSync(join(tmpdir(), 'zerotrust-audit-t04-'));
    checkpointFilePath = join(checkpointDir, 'checkpoints.ndjson');
    app = buildApp({
      appPool: pools.appPool,
      adminPool: pools.adminPool,
      jwtSecret: 'test-jwt-secret-for-ticket-04',
      checkpointFilePath,
      demoMode: true,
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
    rmSync(checkpointFilePath, { force: true });
  });

  afterAll(async () => {
    await app.close();
    await pools.close();
    rmSync(checkpointDir, { recursive: true, force: true });
  });

  it('records READ, WRITE, and DENIED HealthRecord attempts in a per-Tenant SHA-256 hash chain with zero plaintext leakage and enforces audit RBAC', async () => {
    const sensitiveSummary = 'Confidential PTSD intake summary';
    const sensitiveNotes = 'Detailed clinical notes that must never appear in AuditEntries';
    const employeeFullName = 'Elena Rostova';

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
    const globexClinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@globex.test',
      'GlobexClinicianPassword!1',
    );

    await acmeAdmin.createMember({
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
      employeeCode: 'EMP-401',
      fullName: employeeFullName,
    });

    // 1. WRITE (create)
    const record = await acmeClinician.createHealthRecord({
      employeeId: employee.id,
      payload: {
        summary: sensitiveSummary,
        notes: sensitiveNotes,
        riskLevel: 'high',
      },
    });

    // 2. WRITE (append version) — note: SDK reads then posts version
    await acmeClinician.appendHealthRecordVersion(record.id, {
      summary: 'Follow-up v2',
      notes: 'Confidential follow-up notes',
      riskLevel: 'moderate',
    });

    // 3. READ (direct get and blind-index search)
    await acmeClinician.getHealthRecord(record.id);
    await acmeClinician.searchHealthRecordsByEmployee(employee.id);

    // 4. DENIED (unauthorized Role: TenantAdmin and TenantManager)
    const adminReadRes = await fetch(`${baseUrl}/health-records/${record.id}`, {
      headers: { authorization: `Bearer ${acmeAdmin.session.token}` },
    });
    expect(adminReadRes.status).toBe(403);

    const managerCreateRes = await fetch(`${baseUrl}/health-records`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${acmeManager.session.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        id: globalThis.crypto.randomUUID(),
        employeeBlindIndex: record.employeeBlindIndex,
        wrappedDek: 'forged',
        vaultKeyEpoch: 1,
        ciphertext: 'forged',
        iv: 'forged',
      }),
    });
    expect(managerCreateRes.status).toBe(403);

    // 5. DENIED (cross-Tenant attempt by Globex RecordHolder)
    await expect(globexClinician.getHealthRecord(record.id)).rejects.toMatchObject({ status: 404 });

    // TenantManager receives 403 on GET /audit and GET /audit/verify (and those denials are audited too)
    await expect(acmeManager.listAuditEntries()).rejects.toMatchObject({ status: 403 });
    await expect(acmeManager.verifyAuditChain()).rejects.toMatchObject({ status: 403 });

    // TenantAdmin and RecordHolder can inspect and verify Acme's AuditEntries
    const adminAudit = await acmeAdmin.listAuditEntries();
    const clinicianAudit = await acmeClinician.listAuditEntries();
    expect(adminAudit.entries).toEqual(clinicianAudit.entries);
    expect(adminAudit.entries.length).toBeGreaterThanOrEqual(8);

    // Sequence numbers are strictly contiguous starting at 1, and prevHash links cleanly
    adminAudit.entries.forEach((entry, idx) => {
      expect(entry.sequenceNumber).toBe(idx + 1);
      if (idx === 0) {
        expect(entry.prevHash).toBe('0'.repeat(64));
      } else {
        expect(entry.prevHash).toBe(adminAudit.entries[idx - 1]!.entryHash);
      }
      expect(entry.entryHash).toMatch(/^[0-9a-f]{64}$/);
    });

    // Actions include WRITE, READ, and DENIED for Acme
    const actions = adminAudit.entries.map((e) => e.action);
    expect(actions.filter((a) => a === 'WRITE').length).toBe(2);
    expect(actions.filter((a) => a === 'READ').length).toBeGreaterThanOrEqual(3);
    expect(actions.filter((a) => a === 'DENIED').length).toBeGreaterThanOrEqual(4);

    // Zero plaintext HealthRecord content or Employee names in any AuditEntry
    const serializedAudit = JSON.stringify(adminAudit.entries);
    expect(serializedAudit).not.toContain(sensitiveSummary);
    expect(serializedAudit).not.toContain(sensitiveNotes);
    expect(serializedAudit).not.toContain('Follow-up v2');
    expect(serializedAudit).not.toContain(employeeFullName);

    // Cryptographic verification succeeds for both TenantAdmin and RecordHolder
    const adminVerify = await acmeAdmin.verifyAuditChain();
    const clinicianVerify = await acmeClinician.verifyAuditChain();
    expect(adminVerify.valid).toBe(true);
    expect(adminVerify.chainValid).toBe(true);
    expect(adminVerify.checkpointValid).toBe(true);
    expect(adminVerify.entryCount).toBe(adminAudit.entries.length);
    expect(adminVerify.latestSequenceNumber).toBe(adminAudit.entries.length);
    expect(adminVerify.brokenSequenceNumber).toBeNull();
    expect(adminVerify.issues).toEqual([]);
    expect(clinicianVerify).toEqual(adminVerify);

    // Cross-Tenant attempt was recorded as DENIED on Globex's own isolated chain
    const globexAudit = await globexClinician.listAuditEntries();
    expect(globexAudit.entries).toHaveLength(1);
    expect(globexAudit.entries[0]!.action).toBe('DENIED');
    expect(globexAudit.entries[0]!.outcome).toBe('DENIED');
    expect(globexAudit.entries[0]!.targetType).toBe('HealthRecord');
    expect(globexAudit.entries[0]!.targetId).toBe(record.id);

    const globexVerify = await globexClinician.verifyAuditChain();
    expect(globexVerify.valid).toBe(true);
    expect(globexVerify.chainValid).toBe(true);
    expect(globexVerify.checkpointValid).toBe(true);
  });

  it('prevents app_user from executing UPDATE or DELETE on audit_entries and persists Ed25519 checkpoints outside PostgreSQL', async () => {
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

    const employee = await acmeAdmin.createEmployee({
      employeeCode: 'EMP-402',
      fullName: 'Devon Brooks',
    });

    const record = await acmeClinician.createHealthRecord({
      employeeId: employee.id,
      payload: { summary: 'Initial session', notes: 'Private note', riskLevel: 'low' },
    });
    await acmeClinician.getHealthRecord(record.id);

    const audit = await acmeAdmin.listAuditEntries();
    expect(audit.entries).toHaveLength(2);

    // External checkpoint file exists outside PostgreSQL with one signed line per committed AuditEntry
    expect(existsSync(checkpointFilePath)).toBe(true);
    const lines = readFileSync(checkpointFilePath, 'utf8')
      .split('\n')
      .filter((l) => l.trim().length > 0)
      .map(
        (l) =>
          JSON.parse(l) as {
            tenantId: string;
            sequenceNumber: number;
            entryHash: string;
            signatureBase64: string;
          },
      );
    expect(lines).toHaveLength(2);
    expect(lines[1]!.tenantId).toBe(acme.tenant.id);
    expect(lines[1]!.sequenceNumber).toBe(2);
    expect(lines[1]!.entryHash).toBe(audit.entries[1]!.entryHash);
    expect(lines[1]!.signatureBase64.length).toBeGreaterThan(0);

    // Persisted Ed25519 checkpoint key survives server restart and still verifies prior checkpoints
    const restartedApp = buildApp({
      appPool: pools.appPool,
      adminPool: pools.adminPool,
      jwtSecret: 'test-jwt-secret-for-ticket-04',
      checkpointFilePath,
    });
    const restartedUrl = await restartedApp.listen({ port: 0, host: '127.0.0.1' });
    try {
      const restartedAdmin = await ZeroTrustClient.login(
        restartedUrl,
        'admin@acme.test',
        'AcmeAdminPassword!1',
      );
      const restartedVerify = await restartedAdmin.verifyAuditChain();
      expect(restartedVerify.valid).toBe(true);
      expect(restartedVerify.checkpointValid).toBe(true);
      expect(restartedVerify.entryCount).toBe(2);
    } finally {
      await restartedApp.close();
    }

    // PostgreSQL prevents UPDATE and DELETE on audit_entries for app_user
    await expect(
      withTenantTransaction(pools.appPool, acme.tenant.id, async (client) => {
        await client.query(
          `UPDATE audit_entries SET outcome = 'TAMPERED' WHERE sequence_number = 1`,
        );
      }),
    ).rejects.toThrow();

    await expect(
      withTenantTransaction(pools.appPool, acme.tenant.id, async (client) => {
        await client.query(`DELETE FROM audit_entries WHERE sequence_number = 1`);
      }),
    ).rejects.toThrow();
  });

  it('Audit Tamper-Evidence Proof: passes untampered, catches single-row SQL edit at exact sequence number, and catches full-chain hash rewrite via external Ed25519 checkpoint mismatch', async () => {
    await ZeroTrustClient.onboardTenant(baseUrl, {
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

    const employee = await acmeAdmin.createEmployee({
      employeeCode: 'EMP-403',
      fullName: 'Samira Nair',
    });

    // Generate a 4-entry chain: WRITE (1), READ (2), WRITE (3), READ (4)
    const record = await acmeClinician.createHealthRecord({
      employeeId: employee.id,
      payload: { summary: 'Session 1', notes: 'Initial plan', riskLevel: 'low' },
    });
    await acmeClinician.appendHealthRecordVersion(record.id, {
      summary: 'Session 2',
      notes: 'Updated plan',
      riskLevel: 'low',
    });
    await acmeClinician.getHealthRecord(record.id);

    // 1. Untampered chain passes both internal hash-chain and external Ed25519 checkpoint checks
    const initialVerify = await acmeAdmin.verifyAuditChain();
    expect(initialVerify.valid).toBe(true);
    expect(initialVerify.chainValid).toBe(true);
    expect(initialVerify.checkpointValid).toBe(true);
    expect(initialVerify.entryCount).toBe(4);
    expect(initialVerify.brokenSequenceNumber).toBeNull();
    expect(initialVerify.issues).toEqual([]);

    // 2. Single-row SQL alteration at sequence 2 is caught at the exact broken sequence number
    const singleTamper = await acmeAdmin.simulateAuditTamper({
      mode: 'single-row',
      sequenceNumber: 2,
      newOutcome: 'TAMPERED',
    });
    expect(singleTamper.tampered).toBe(true);
    expect(singleTamper.mode).toBe('single-row');
    expect(singleTamper.sequenceNumber).toBe(2);

    const afterSingleTamper = await acmeAdmin.verifyAuditChain();
    expect(afterSingleTamper.valid).toBe(false);
    expect(afterSingleTamper.chainValid).toBe(false);
    expect(afterSingleTamper.brokenSequenceNumber).toBe(2);
    expect(afterSingleTamper.issues.some((issue) => issue.includes('sequence 2'))).toBe(true);

    // 3. Full-chain SQL hash rewrite from sequence 2 onward makes internal hashes consistent,
    //    but is STILL caught by the external Ed25519 checkpoint mismatch!
    const fullRewrite = await acmeAdmin.simulateAuditTamper({
      mode: 'full-chain-rewrite',
      sequenceNumber: 2,
      newOutcome: 'REWRITTEN_ALLOWED',
    });
    expect(fullRewrite.tampered).toBe(true);
    expect(fullRewrite.mode).toBe('full-chain-rewrite');
    expect(fullRewrite.rewrittenCount).toBe(3); // sequences 2, 3, 4

    const afterFullRewrite = await acmeAdmin.verifyAuditChain();
    expect(afterFullRewrite.valid).toBe(false);
    expect(afterFullRewrite.chainValid).toBe(true);
    expect(afterFullRewrite.checkpointValid).toBe(false);
    expect(afterFullRewrite.issues.some((issue) => /checkpoint/i.test(issue))).toBe(true);
  });

  it('gates POST /demo/tamper-audit behind DEMO_MODE=true', async () => {
    const nonDemoApp = buildApp({
      appPool: pools.appPool,
      adminPool: pools.adminPool,
      jwtSecret: 'test-jwt-secret-non-demo',
      checkpointFilePath,
      demoMode: false,
    });
    const nonDemoUrl = await nonDemoApp.listen({ port: 0, host: '127.0.0.1' });

    try {
      await ZeroTrustClient.onboardTenant(nonDemoUrl, {
        tenantName: 'Prod Corp',
        admin: { email: 'admin@prod.test', password: 'ProdAdminPassword!1' },
        recordHolder: { email: 'clinician@prod.test', password: 'ProdClinicianPassword!1' },
      });
      const prodAdmin = await ZeroTrustClient.login(
        nonDemoUrl,
        'admin@prod.test',
        'ProdAdminPassword!1',
      );

      await expect(
        prodAdmin.simulateAuditTamper({
          mode: 'single-row',
          sequenceNumber: 1,
        }),
      ).rejects.toMatchObject({ status: 404 });
    } finally {
      await nonDemoApp.close();
    }
  });
});
