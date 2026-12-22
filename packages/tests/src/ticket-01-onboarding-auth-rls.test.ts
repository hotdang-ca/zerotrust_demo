import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  ApiError,
  ZeroTrustClient,
  combineShares,
  unwrapVaultBundleWithRecoveryKey,
  type KeyWrappingProvider,
  type TenantVaultBundle,
} from '@zerotrust/sdk';
import {
  buildApp,
  createDbPools,
  runMigrations,
  withTenantTransaction,
  type DbPools,
} from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

describe('Ticket 01: Tenant onboarding, split-password auth, and PostgreSQL RLS', () => {
  let pools: DbPools;
  let app: FastifyInstance;
  let baseUrl: string;

  beforeAll(async () => {
    await runMigrations();
    pools = createDbPools();
    app = buildApp({ appPool: pools.appPool, jwtSecret: 'test-jwt-secret-for-ticket-01' });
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

  it('onboards a Tenant client-side with epoch-1 Vault Bundle and 3 RecoveryShares without leaking secrets to Postgres', async () => {
    const adminPassword = 'AdminSecretPassword!1';
    const clinicianPassword = 'ClinicianSecretPassword!1';

    const onboarded = await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: adminPassword },
      recordHolder: { email: 'clinician@acme.test', password: clinicianPassword },
    });

    expect(onboarded.tenant.name).toBe('Acme Corp');
    expect(onboarded.tenant.currentVaultEpoch).toBe(1);
    expect(onboarded.roles.map((r) => r.capability).sort()).toEqual([
      'RecordHolder',
      'TenantAdmin',
      'TenantManager',
    ]);
    expect(onboarded.recoveryShares).toHaveLength(3);
    expect(new Set(onboarded.recoveryShares).size).toBe(3);

    // Raw DB inspection: verify rows exist and zero secrets leaked
    const vaultKeyRows = await pools.adminPool.query(
      'SELECT member_id, is_recovery_slot, wrapped_vault_bundle FROM tenant_vault_keys WHERE tenant_id = $1',
      [onboarded.tenant.id],
    );
    expect(vaultKeyRows.rows).toHaveLength(2);
    expect(vaultKeyRows.rows.filter((r) => r.is_recovery_slot)).toHaveLength(1);
    expect(vaultKeyRows.rows.filter((r) => r.member_id === onboarded.recordHolder.id)).toHaveLength(
      1,
    );
    expect(vaultKeyRows.rows.filter((r) => r.member_id === onboarded.admin.id)).toHaveLength(0);

    const membersDump = await pools.adminPool.query<{
      encrypted_private_key: string;
    }>('SELECT * FROM members');
    const serializedDb = JSON.stringify({
      members: membersDump.rows,
      vaultKeys: vaultKeyRows.rows,
    });

    expect(serializedDb).not.toContain(adminPassword);
    expect(serializedDb).not.toContain(clinicianPassword);
    expect(serializedDb).not.toContain(onboarded.vaultBundle.vaultKeyBase64);
    expect(serializedDb).not.toContain(onboarded.vaultBundle.blindIndexKeyBase64);

    // Stored private keys must not be importable as raw plaintext PKCS#8 DER
    for (const row of membersDump.rows) {
      const rawBytes = Buffer.from(row.encrypted_private_key, 'base64');
      await expect(
        globalThis.crypto.subtle.importKey(
          'pkcs8',
          rawBytes,
          { name: 'RSA-OAEP', hash: 'SHA-256' },
          false,
          ['decrypt'],
        ),
      ).rejects.toThrow();
    }
  });

  it('authenticates RecordHolder and TenantAdmin across two Tenants via split-password derivation and unlocks only RecordHolder Vault Bundles', async () => {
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

    // RecordHolders can log in and unwrap their respective Tenant Vault Bundles
    const acmeClinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@acme.test',
      'AcmeClinicianPassword!1',
    );
    const acmeBundle = await acmeClinician.fetchAndUnwrapVaultBundle();
    expect(acmeBundle).toEqual(acme.vaultBundle);

    const globexClinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@globex.test',
      'GlobexClinicianPassword!1',
    );
    const globexBundle = await globexClinician.fetchAndUnwrapVaultBundle();
    expect(globexBundle).toEqual(globex.vaultBundle);
    expect(acmeBundle.vaultKeyBase64).not.toBe(globexBundle.vaultKeyBase64);

    // TenantAdmins across both Tenants log in with JWT, but are rejected (403) from the Vault Key endpoint
    const acmeAdmin = await ZeroTrustClient.login(
      baseUrl,
      'admin@acme.test',
      'AcmeAdminPassword!1',
    );
    expect(acmeAdmin.session.member.roleCapability).toBe('TenantAdmin');
    await expect(acmeAdmin.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({
      status: 403,
    });

    const globexAdmin = await ZeroTrustClient.login(
      baseUrl,
      'admin@globex.test',
      'GlobexAdminPassword!1',
    );
    expect(globexAdmin.session.member.roleCapability).toBe('TenantAdmin');
    await expect(globexAdmin.fetchAndUnwrapVaultBundle()).rejects.toMatchObject({
      status: 403,
    });

    // Wrong password is rejected with 401
    await expect(
      ZeroTrustClient.login(baseUrl, 'clinician@acme.test', 'WrongPassword!'),
    ).rejects.toBeInstanceOf(ApiError);
    await expect(
      ZeroTrustClient.login(baseUrl, 'clinician@acme.test', 'WrongPassword!'),
    ).rejects.toMatchObject({ status: 401 });

    // Any 2 of 3 RecoveryShares reconstruct the recovery key and unwrap the stored recovery slot
    const recoveryRow = await pools.adminPool.query<{ wrapped_vault_bundle: string }>(
      `SELECT wrapped_vault_bundle
       FROM tenant_vault_keys
       WHERE tenant_id = $1 AND is_recovery_slot = true`,
      [acme.tenant.id],
    );
    const reconstructedKey = combineShares([acme.recoveryShares[0]!, acme.recoveryShares[2]!]);
    const recoveredBundle = await unwrapVaultBundleWithRecoveryKey(
      recoveryRow.rows[0]!.wrapped_vault_bundle,
      reconstructedKey,
      1,
    );
    expect(recoveredBundle).toEqual(acme.vaultBundle);
  });

  it('supports swapping the KeyWrappingProvider seam for future HYOK/Tenant-KMS integration (ADR-0001)', async () => {
    const customProvider: KeyWrappingProvider = {
      kind: 'stub-tenant-kms',
      async wrapVaultKey(bundle: TenantVaultBundle) {
        return JSON.stringify({ kmsWrapped: true, payload: bundle });
      },
      async unwrapVaultKey(wrappedBundle: string) {
        const parsed = JSON.parse(wrappedBundle) as {
          kmsWrapped: boolean;
          payload: TenantVaultBundle;
        };
        if (!parsed.kmsWrapped) throw new Error('Expected KMS envelope');
        return parsed.payload;
      },
    };

    const onboarded = await ZeroTrustClient.onboardTenant(
      baseUrl,
      {
        tenantName: 'KMS Ready Corp',
        admin: { email: 'admin@kms.test', password: 'KmsAdminPassword!1' },
        recordHolder: { email: 'clinician@kms.test', password: 'KmsClinicianPassword!1' },
      },
      customProvider,
    );

    const clinician = await ZeroTrustClient.login(
      baseUrl,
      'clinician@kms.test',
      'KmsClinicianPassword!1',
      customProvider,
    );
    const unwrapped = await clinician.fetchAndUnwrapVaultBundle();
    expect(unwrapped).toEqual(onboarded.vaultBundle);
  });

  it('enforces ENABLE + FORCE ROW LEVEL SECURITY on all tenant-scoped tables for app_user', async () => {
    const expectedTables = [
      'audit_entries',
      'employees',
      'health_record_versions',
      'health_records',
      'members',
      'roles',
      'tenant_vault_keys',
      'tenants',
    ];

    const rlsStatus = await pools.adminPool.query<{
      relname: string;
      relrowsecurity: boolean;
      relforcerowsecurity: boolean;
    }>(
      `SELECT relname, relrowsecurity, relforcerowsecurity
       FROM pg_class
       WHERE relnamespace = 'public'::regnamespace
         AND relname = ANY($1::text[])
       ORDER BY relname`,
      [expectedTables],
    );

    expect(rlsStatus.rows.map((r) => r.relname)).toEqual(expectedTables);
    for (const row of rlsStatus.rows) {
      expect(row.relrowsecurity).toBe(true);
      expect(row.relforcerowsecurity).toBe(true);
    }

    const roleInfo = await pools.adminPool.query<{
      rolsuper: boolean;
      rolbypassrls: boolean;
    }>(`SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'app_user'`);
    expect(roleInfo.rows[0]).toEqual({ rolsuper: false, rolbypassrls: false });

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

    // Without app.current_tenant_id set, app_user sees 0 rows across tenant tables
    const unscopedTenants = await pools.appPool.query('SELECT id FROM tenants');
    const unscopedMembers = await pools.appPool.query('SELECT id FROM members');
    const unscopedVaultKeys = await pools.appPool.query('SELECT id FROM tenant_vault_keys');
    expect(unscopedTenants.rows).toHaveLength(0);
    expect(unscopedMembers.rows).toHaveLength(0);
    expect(unscopedVaultKeys.rows).toHaveLength(0);

    // Scoped to Acme, app_user sees only Acme rows and zero Globex rows
    const acmeScoped = await withTenantTransaction(
      pools.appPool,
      acme.tenant.id,
      async (client) => {
        const tenants = await client.query<{ id: string }>('SELECT id FROM tenants');
        const members = await client.query<{ tenant_id: string }>('SELECT tenant_id FROM members');
        const keys = await client.query<{ tenant_id: string }>(
          'SELECT tenant_id FROM tenant_vault_keys',
        );
        return { tenants: tenants.rows, members: members.rows, keys: keys.rows };
      },
    );

    expect(acmeScoped.tenants.map((t) => t.id)).toEqual([acme.tenant.id]);
    expect(acmeScoped.members.every((m) => m.tenant_id === acme.tenant.id)).toBe(true);
    expect(acmeScoped.keys.every((k) => k.tenant_id === acme.tenant.id)).toBe(true);
    expect(acmeScoped.members.some((m) => m.tenant_id === globex.tenant.id)).toBe(false);
  });

  it('rejects duplicate Member emails during onboarding with 409 Conflict', async () => {
    await ZeroTrustClient.onboardTenant(baseUrl, {
      tenantName: 'Acme Corp',
      admin: { email: 'admin@acme.test', password: 'AcmeAdminPassword!1' },
      recordHolder: { email: 'clinician@acme.test', password: 'AcmeClinicianPassword!1' },
    });

    await expect(
      ZeroTrustClient.onboardTenant(baseUrl, {
        tenantName: 'Duplicate Corp',
        admin: { email: 'admin@acme.test', password: 'AnotherPassword!1' },
        recordHolder: { email: 'clinician@dup.test', password: 'AnotherPassword!2' },
      }),
    ).rejects.toMatchObject({ status: 409 });
  });
});
