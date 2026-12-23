import { randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  AzureKeyVaultBackend,
  KmsKeyDisabledError,
  LocalKmsBackend,
  LocalTenantIdpVerifier,
  buildKeyAccessApp,
  createKmsBackendFromEnv,
  parseAzureKeyUri,
  resolveDefaultKeyUriFromEnv,
  signTenantIdpToken,
  type AzureKeyVaultClientFactory,
} from '@zerotrust/kms-proxy';
import {
  KmsKeyAccessError,
  TenantKmsKeyProvider,
  ZeroTrustClient,
  generateVaultBundle,
} from '@zerotrust/sdk';
import { buildApp, createDbPools, runMigrations, type DbPools } from '@zerotrust/server';
import type { FastifyInstance } from 'fastify';

const VENDOR_JWT_SECRET = 'vendor-jwt-secret-hyok-04-distinct';
const TENANT_IDP_SECRET = 'maple-health-idp-secret-hyok-04';
const TENANT_ID = '44444444-4444-4444-8444-444444444444';
const SAMPLE_AZURE_KEY_URI = 'https://maple-hyok-demo.vault.azure.net/keys/tenant-master-key';
const RUN_LIVE_AZURE_TEST = process.env.AZURE_KEY_VAULT_TEST === 'true';

if (RUN_LIVE_AZURE_TEST) {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
  const envFile = join(repoRoot, '.env');
  if (existsSync(envFile) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(envFile);
  }
}

async function createInMemoryAzureKeyVaultFactory() {
  const pair = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    false,
    ['encrypt', 'decrypt'],
  );

  let keyEnabled = true;
  const observedWrapAlgorithms: string[] = [];
  const observedUnwrapAlgorithms: string[] = [];

  const factory: AzureKeyVaultClientFactory = {
    getKeyClient: () => ({
      async getKey(name: string, options?: { version?: string }) {
        return {
          name,
          properties: {
            enabled: keyEnabled,
            version: options?.version ?? 'v1-live-version',
          },
        };
      },
      async updateKeyProperties(name: string, version: string, options: { enabled: boolean }) {
        keyEnabled = options.enabled;
        return {
          name,
          properties: {
            enabled: keyEnabled,
            version,
          },
        };
      },
    }),
    getCryptographyClient: () => ({
      async wrapKey(algorithm: 'RSA-OAEP-256', plaintextKey: Uint8Array) {
        observedWrapAlgorithms.push(algorithm);
        if (!keyEnabled) {
          const err = new Error('Key is disabled') as Error & {
            statusCode?: number;
            code?: string;
          };
          err.statusCode = 403;
          err.code = 'Forbidden';
          throw err;
        }
        const copy = new Uint8Array(plaintextKey.byteLength);
        copy.set(plaintextKey);
        const encrypted = await globalThis.crypto.subtle.encrypt(
          { name: 'RSA-OAEP' },
          pair.publicKey,
          copy.buffer,
        );
        return { result: new Uint8Array(encrypted) };
      },
      async unwrapKey(algorithm: 'RSA-OAEP-256', wrappedKey: Uint8Array) {
        observedUnwrapAlgorithms.push(algorithm);
        if (!keyEnabled) {
          const err = new Error('Operation unwrapKey is not allowed on a disabled key') as Error & {
            statusCode?: number;
            code?: string;
          };
          err.statusCode = 403;
          err.code = 'Forbidden';
          throw err;
        }
        const copy = new Uint8Array(wrappedKey.byteLength);
        copy.set(wrappedKey);
        const decrypted = await globalThis.crypto.subtle.decrypt(
          { name: 'RSA-OAEP' },
          pair.privateKey,
          copy.buffer,
        );
        return { result: new Uint8Array(decrypted) };
      },
    }),
  };

  return {
    factory,
    observedWrapAlgorithms,
    observedUnwrapAlgorithms,
    setRemoteDisabled: (disabled: boolean) => {
      keyEnabled = !disabled;
    },
  };
}

describe('HYOK Ticket 04: AzureKeyVaultBackend contract & KeyAccessService integration', () => {
  it('parses valid Azure Key Vault key URIs and rejects invalid or non-HTTPS URIs', () => {
    expect(parseAzureKeyUri('https://maple-kv.vault.azure.net/keys/tenant-master-key')).toEqual({
      vaultUrl: 'https://maple-kv.vault.azure.net',
      keyName: 'tenant-master-key',
      keyVersion: undefined,
    });

    expect(
      parseAzureKeyUri('https://maple-kv.vault.azure.net/keys/tenant-master-key/abc123version'),
    ).toEqual({
      vaultUrl: 'https://maple-kv.vault.azure.net',
      keyName: 'tenant-master-key',
      keyVersion: 'abc123version',
    });

    expect(() => parseAzureKeyUri('http://maple-kv.vault.azure.net/keys/my-key')).toThrow(/https/i);
    expect(() => parseAzureKeyUri('local://maple-health/tenant-master-key-v1')).toThrow();
    expect(() => parseAzureKeyUri('https://maple-kv.vault.azure.net/secrets/not-a-key')).toThrow();
  });

  it('wraps and unwraps via RSA-OAEP-256, toggles enabled status, and maps disabled keys to KmsKeyDisabledError through KeyAccessService', async () => {
    const { factory, observedWrapAlgorithms, observedUnwrapAlgorithms, setRemoteDisabled } =
      await createInMemoryAzureKeyVaultFactory();
    const backend = new AzureKeyVaultBackend({ clientFactory: factory });
    expect(backend.kind).toBe('azure-key-vault');
    expect(backend.wrapAlgorithm).toBe('AZURE-KV-RSA-OAEP-256+AES-256-GCM');

    const app = buildKeyAccessApp({
      backend,
      tokenVerifier: new LocalTenantIdpVerifier(TENANT_IDP_SECRET),
      defaultKeyUri: SAMPLE_AZURE_KEY_URI,
    });
    const address = await app.listen({ port: 0, host: '127.0.0.1' });

    try {
      const healthRes = await fetch(`${address}/health`);
      expect(healthRes.status).toBe(200);
      expect(await healthRes.json()).toEqual({ ok: true, backendKind: 'azure-key-vault' });

      const rhToken = signTenantIdpToken(
        { sub: 'rh-1', tenantId: TENANT_ID, roleCapability: 'RecordHolder' },
        TENANT_IDP_SECRET,
      );
      const adminToken = signTenantIdpToken(
        {
          sub: 'admin-1',
          tenantId: TENANT_ID,
          roleCapability: 'TenantAdmin',
          securityAdmin: true,
        },
        TENANT_IDP_SECRET,
      );

      const provider = new TenantKmsKeyProvider();
      const bundle = generateVaultBundle(1);
      const wrapped = await provider.wrapVaultKey(bundle, {
        kmsEndpoint: address,
        keyUri: SAMPLE_AZURE_KEY_URI,
        tenantId: TENANT_ID,
        tenantIdpToken: rhToken,
      });

      const envelope = JSON.parse(wrapped) as { alg: string; keyUri: string };
      expect(envelope.alg).toBe('AZURE-KV-RSA-OAEP-256+AES-256-GCM');
      expect(envelope.keyUri).toBe(SAMPLE_AZURE_KEY_URI);

      const unwrapped = await provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: rhToken,
      });
      expect(unwrapped).toEqual(bundle);
      expect(observedWrapAlgorithms).toEqual(['RSA-OAEP-256']);
      expect(observedUnwrapAlgorithms).toEqual(['RSA-OAEP-256']);

      // Disable via KeyAccessService kill-switch -> updates Azure key properties
      const disableRes = await fetch(`${address}/v1/policy/kill-switch`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          tenantId: TENANT_ID,
          keyUri: SAMPLE_AZURE_KEY_URI,
          enabled: false,
        }),
      });
      expect(disableRes.status).toBe(200);
      expect(await disableRes.json()).toMatchObject({
        enabled: false,
        backendKind: 'azure-key-vault',
        algorithm: 'AZURE-KV-RSA-OAEP-256+AES-256-GCM',
      });

      // Unwrap fails with 403 KEY_DISABLED
      try {
        await provider.unwrapVaultKey(wrapped, {
          kmsEndpoint: address,
          tenantId: TENANT_ID,
          tenantIdpToken: rhToken,
        });
        expect.unreachable('Expected unwrap to fail when Azure Key Vault key is disabled');
      } catch (err) {
        expect(err).toBeInstanceOf(KmsKeyAccessError);
        expect((err as KmsKeyAccessError).status).toBe(403);
        expect((err as KmsKeyAccessError).code).toBe('KEY_DISABLED');
      }

      // Direct backend.unwrapKey also maps remote Azure 403 disabled error to KmsKeyDisabledError
      setRemoteDisabled(true);
      await expect(
        backend.unwrapKey(SAMPLE_AZURE_KEY_URI, new Uint8Array([1, 2, 3])),
      ).rejects.toBeInstanceOf(KmsKeyDisabledError);

      // Re-enable via kill-switch -> unwrapping recovers
      const enableRes = await fetch(`${address}/v1/policy/kill-switch`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          tenantId: TENANT_ID,
          keyUri: SAMPLE_AZURE_KEY_URI,
          enabled: true,
        }),
      });
      expect(enableRes.status).toBe(200);

      const recovered = await provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: rhToken,
      });
      expect(recovered).toEqual(bundle);
    } finally {
      await app.close();
    }
  });

  it('selects AzureKeyVaultBackend when configured via env vars and defaults to LocalKmsBackend otherwise', () => {
    const defaultBackend = createKmsBackendFromEnv({});
    expect(defaultBackend).toBeInstanceOf(LocalKmsBackend);
    expect(defaultBackend.kind).toBe('local');
    expect(resolveDefaultKeyUriFromEnv({}, defaultBackend.kind)).toBe(
      'local://maple-health/tenant-master-key-v1',
    );

    const explicitAzureBackend = createKmsBackendFromEnv({
      KMS_BACKEND: 'azure-key-vault',
      AZURE_TENANT_ID: '00000000-0000-0000-0000-000000000001',
      AZURE_CLIENT_ID: '00000000-0000-0000-0000-000000000002',
      AZURE_CLIENT_SECRET: 'dummy-secret-not-used-offline',
    });
    expect(explicitAzureBackend).toBeInstanceOf(AzureKeyVaultBackend);
    expect(explicitAzureBackend.kind).toBe('azure-key-vault');

    const inferredAzureBackend = createKmsBackendFromEnv({
      AZURE_KEY_VAULT_KEY_URI: SAMPLE_AZURE_KEY_URI,
    });
    expect(inferredAzureBackend).toBeInstanceOf(AzureKeyVaultBackend);
    expect(
      resolveDefaultKeyUriFromEnv(
        { AZURE_KEY_VAULT_KEY_URI: SAMPLE_AZURE_KEY_URI },
        inferredAzureBackend.kind,
      ),
    ).toBe(SAMPLE_AZURE_KEY_URI);

    const explicitLocalOverridesAzure = createKmsBackendFromEnv({
      KMS_BACKEND: 'local',
      AZURE_KEY_VAULT_KEY_URI: SAMPLE_AZURE_KEY_URI,
    });
    expect(explicitLocalOverridesAzure).toBeInstanceOf(LocalKmsBackend);

    expect(() => createKmsBackendFromEnv({ KMS_BACKEND: 'unsupported-kms' })).toThrow(
      /Unsupported KMS_BACKEND/i,
    );
  });

  it('does not misclassify Azure RBAC 403 Forbidden errors as KmsKeyDisabledError', async () => {
    const rbacDeniedBackend = new AzureKeyVaultBackend({
      clientFactory: {
        getKeyClient: () => ({
          async getKey() {
            return { properties: { enabled: true, version: 'v1' } };
          },
          async updateKeyProperties() {
            return { properties: { enabled: true, version: 'v1' } };
          },
        }),
        getCryptographyClient: () => ({
          async wrapKey() {
            const err = new Error(
              'Caller is not authorized to perform action on resource: keys/wrap',
            ) as Error & { statusCode?: number; code?: string };
            err.statusCode = 403;
            err.code = 'Forbidden';
            throw err;
          },
          async unwrapKey() {
            const err = new Error(
              'Caller is not authorized to perform action on resource: keys/unwrap',
            ) as Error & { statusCode?: number; code?: string };
            err.statusCode = 403;
            err.code = 'Forbidden';
            throw err;
          },
        }),
      },
    });

    await expect(
      rbacDeniedBackend.unwrapKey(SAMPLE_AZURE_KEY_URI, new Uint8Array([1, 2, 3])),
    ).rejects.not.toBeInstanceOf(KmsKeyDisabledError);
  });
});

describe.runIf(RUN_LIVE_AZURE_TEST)(
  'HYOK Ticket 04: Live Azure Key Vault (canadacentral) end-to-end HYOK proof',
  () => {
    let pools: DbPools;
    let vendorApp: FastifyInstance;
    let vendorBaseUrl: string;
    let kmsApp: FastifyInstance;
    let kmsBaseUrl: string;
    let checkpointDir: string;
    let liveKeyUri: string;

    beforeAll(async () => {
      liveKeyUri = process.env.AZURE_KEY_VAULT_KEY_URI?.trim() ?? '';
      if (!liveKeyUri) {
        throw new Error(
          'AZURE_KEY_VAULT_KEY_URI is required when AZURE_KEY_VAULT_TEST=true. Run ./scripts/setup-azure-key-vault.sh first.',
        );
      }
      parseAzureKeyUri(liveKeyUri);

      await runMigrations();
      pools = createDbPools();
      checkpointDir = mkdtempSync(join(tmpdir(), 'zerotrust-hyok-04-azure-'));

      vendorApp = buildApp({
        appPool: pools.appPool,
        adminPool: pools.adminPool,
        jwtSecret: VENDOR_JWT_SECRET,
        checkpointFilePath: join(checkpointDir, 'checkpoints.ndjson'),
        demoMode: false,
      });
      vendorBaseUrl = await vendorApp.listen({ port: 0, host: '127.0.0.1' });

      const azureBackend = new AzureKeyVaultBackend({
        tenantId: process.env.AZURE_TENANT_ID,
        clientId: process.env.AZURE_CLIENT_ID,
        clientSecret: process.env.AZURE_CLIENT_SECRET,
      });

      kmsApp = buildKeyAccessApp({
        backend: azureBackend,
        tokenVerifier: new LocalTenantIdpVerifier(TENANT_IDP_SECRET),
        defaultKeyUri: liveKeyUri,
      });
      kmsBaseUrl = await kmsApp.listen({ port: 0, host: '127.0.0.1' });
    });

    afterAll(async () => {
      if (kmsApp) {
        await kmsApp.close();
      }
      if (vendorApp) {
        await vendorApp.close();
      }
      if (pools) {
        await pools.close();
      }
      if (checkpointDir) {
        rmSync(checkpointDir, { recursive: true, force: true });
      }
    });

    it(
      'proves end-to-end tenant-kms onboarding, encrypted HealthRecord decryption, real Azure Key Vault key-disable kill-switch failure, and key re-enable recovery',
      { timeout: 60_000 },
      async () => {
        const healthRes = await fetch(`${kmsBaseUrl}/health`);
        expect(healthRes.status).toBe(200);
        expect(await healthRes.json()).toEqual({ ok: true, backendKind: 'azure-key-vault' });

        const tenantId = randomUUID();
        const emailSuffix = tenantId.slice(0, 8);
        const onboardingToken = signTenantIdpToken(
          {
            sub: `live-azure-onboarding-${emailSuffix}`,
            tenantId,
            email: `clinician-${emailSuffix}@maplehealth.ca`,
            roleCapability: 'RecordHolder',
          },
          TENANT_IDP_SECRET,
        );

        const onboarded = await ZeroTrustClient.onboardTenant(vendorBaseUrl, {
          tenantId,
          tenantName: `Maple Health Live Azure (${emailSuffix})`,
          keyProviderKind: 'tenant-kms',
          kms: {
            kmsEndpoint: kmsBaseUrl,
            kmsKeyUri: liveKeyUri,
            tenantIdpToken: onboardingToken,
          },
          admin: {
            email: `admin-${emailSuffix}@maplehealth.ca`,
            password: 'MapleLiveAdminPassword!1',
          },
          recordHolder: {
            email: `clinician-${emailSuffix}@maplehealth.ca`,
            password: 'MapleLiveClinicianPassword!1',
          },
        });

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

        const clinicianIdpToken = signTenantIdpToken(
          {
            sub: onboarded.recordHolder.id,
            tenantId,
            email: onboarded.recordHolder.email,
            roleCapability: 'RecordHolder',
          },
          TENANT_IDP_SECRET,
        );

        const [admin, clinician] = await Promise.all([
          ZeroTrustClient.login(vendorBaseUrl, onboarded.admin.email, 'MapleLiveAdminPassword!1'),
          ZeroTrustClient.login(
            vendorBaseUrl,
            onboarded.recordHolder.email,
            'MapleLiveClinicianPassword!1',
            { tenantIdpToken: clinicianIdpToken },
          ),
        ]);

        // Verify raw PostgreSQL KMS slot uses the Azure RSA-OAEP-256 hybrid envelope
        const { rows: vaultKeyRows } = await pools.adminPool.query<{
          is_kms_slot: boolean;
          wrapped_vault_bundle: string;
        }>(
          `SELECT is_kms_slot, wrapped_vault_bundle
           FROM tenant_vault_keys
           WHERE tenant_id = $1`,
          [tenantId],
        );
        expect(vaultKeyRows).toHaveLength(1);
        expect(vaultKeyRows[0]!.is_kms_slot).toBe(true);
        const storedEnvelope = JSON.parse(vaultKeyRows[0]!.wrapped_vault_bundle) as {
          alg: string;
          keyUri: string;
        };
        expect(storedEnvelope.alg).toBe('AZURE-KV-RSA-OAEP-256+AES-256-GCM');
        expect(storedEnvelope.keyUri).toBe(liveKeyUri);

        // Create Employee and encrypted HealthRecord
        const employee = await admin.createEmployee({
          employeeCode: `MAPLE-AZ-${emailSuffix}`,
          fullName: 'Claire Tremblay',
        });

        const secretSummary = `Live Azure HYOK clinical intake (${emailSuffix})`;
        const secretNotes = 'Confidential mental-health assessment protected by Azure Key Vault';
        const created = await clinician.createHealthRecord({
          employeeId: employee.id,
          payload: {
            summary: secretSummary,
            notes: secretNotes,
            riskLevel: 'moderate',
          },
        });

        // Decrypt and blind-search while Azure TenantMasterKey is enabled
        const decrypted = await clinician.getHealthRecord(created.id);
        expect(decrypted.versions[0]!.payload.summary).toBe(secretSummary);
        expect(decrypted.versions[0]!.payload.notes).toBe(secretNotes);

        const searchResults = await clinician.searchHealthRecordsByEmployee(employee.id);
        expect(searchResults.map((r) => r.id)).toContain(created.id);

        // Disable real Azure Key Vault TenantMasterKey and guarantee re-enable in finally
        let disabledInAzure = false;
        try {
          const disableRes = await fetch(`${kmsBaseUrl}/v1/policy/kill-switch`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              authorization: `Bearer ${adminIdpToken}`,
            },
            body: JSON.stringify({ tenantId, keyUri: liveKeyUri, enabled: false }),
          });
          expect(disableRes.status).toBe(200);
          expect(await disableRes.json()).toMatchObject({
            enabled: false,
            backendKind: 'azure-key-vault',
          });
          disabledInAzure = true;

          const statusDisabledRes = await fetch(
            `${kmsBaseUrl}/v1/keys/status?keyUri=${encodeURIComponent(liveKeyUri)}`,
            { headers: { authorization: `Bearer ${adminIdpToken}` } },
          );
          expect(statusDisabledRes.status).toBe(200);
          expect(await statusDisabledRes.json()).toMatchObject({
            enabled: false,
            backendKind: 'azure-key-vault',
          });

          // Decryption immediately fails against the disabled Azure Key Vault key
          await expect(clinician.getHealthRecord(created.id)).rejects.toThrow(/403|disabled/i);

          // Re-enable real Azure Key Vault TenantMasterKey -> decryption recovers
          const enableRes = await fetch(`${kmsBaseUrl}/v1/policy/kill-switch`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              authorization: `Bearer ${adminIdpToken}`,
            },
            body: JSON.stringify({ tenantId, keyUri: liveKeyUri, enabled: true }),
          });
          expect(enableRes.status).toBe(200);
          expect(await enableRes.json()).toMatchObject({
            enabled: true,
            backendKind: 'azure-key-vault',
          });
          disabledInAzure = false;

          const recovered = await clinician.getHealthRecord(created.id);
          expect(recovered.versions[0]!.payload.summary).toBe(secretSummary);
          expect(recovered.versions[0]!.payload.notes).toBe(secretNotes);
        } finally {
          if (disabledInAzure) {
            await fetch(`${kmsBaseUrl}/v1/policy/kill-switch`, {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                authorization: `Bearer ${adminIdpToken}`,
              },
              body: JSON.stringify({ tenantId, keyUri: liveKeyUri, enabled: true }),
            }).catch(() => {});
          }
        }

        const verification = await admin.verifyAuditChain();
        expect(verification.valid).toBe(true);
        expect(verification.chainValid).toBe(true);
        expect(verification.checkpointValid).toBe(true);
      },
    );
  },
);
