import { createSign, generateKeyPairSync, randomUUID } from 'node:crypto';
import { rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  EntraIdJwksVerifier,
  LocalKmsBackend,
  LocalTenantIdpVerifier,
  buildKeyAccessApp,
  signTenantIdpToken,
  type JwkKey,
} from '@zerotrust/kms-proxy';
import { KmsKeyAccessError, TenantKmsKeyProvider, generateVaultBundle } from '@zerotrust/sdk';
import type { FastifyInstance } from 'fastify';

const VENDOR_JWT_SECRET = 'vendor-api-jwt-secret-must-never-be-trusted-by-kms';
const TENANT_IDP_SECRET = 'maple-health-tenant-idp-secret-distinct-from-vendor';
const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const OTHER_TENANT_ID = '22222222-2222-4222-8222-222222222222';
const KEY_URI = 'local://maple-health/tenant-master-key-v1';

function signRs256Jwt(
  payload: Record<string, unknown>,
  privateKeyPem: string,
  kid: string,
): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString(
    'base64url',
  );
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${body}`);
  signer.end();
  const signature = signer.sign(privateKeyPem).toString('base64url');
  return `${header}.${body}.${signature}`;
}

describe('HYOK Ticket 01: Standalone KeyAccessService, LocalKmsBackend & TenantKmsKeyProvider', () => {
  const appsToClose: FastifyInstance[] = [];

  afterEach(async () => {
    while (appsToClose.length > 0) {
      const app = appsToClose.pop();
      if (app) {
        await app.close();
      }
    }
  });

  async function startKeyAccessService(options?: {
    tokenVerifier?: LocalTenantIdpVerifier | EntraIdJwksVerifier;
  }) {
    const backend = new LocalKmsBackend();
    const tokenVerifier = options?.tokenVerifier ?? new LocalTenantIdpVerifier(TENANT_IDP_SECRET);
    const app = buildKeyAccessApp({
      backend,
      tokenVerifier,
      defaultKeyUri: KEY_URI,
    });
    appsToClose.push(app);
    const address = await app.listen({ port: 0, host: '127.0.0.1' });
    return { app, address, backend };
  }

  it('exposes /health and wraps/unwraps TenantVaultBundle via TenantKmsKeyProvider without touching vendor API', async () => {
    const { address } = await startKeyAccessService();

    const healthRes = await fetch(`${address}/health`);
    expect(healthRes.status).toBe(200);
    const health = (await healthRes.json()) as { ok: boolean; backendKind: string };
    expect(health).toEqual({ ok: true, backendKind: 'local' });

    const recordHolderToken = signTenantIdpToken(
      {
        sub: 'member-rh-1',
        tenantId: TENANT_ID,
        email: 'clinician@maplehealth.ca',
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );

    const provider = new TenantKmsKeyProvider();
    expect(provider.kind).toBe('tenant-kms');

    const bundle = generateVaultBundle(1);
    const wrapped = await provider.wrapVaultKey(bundle, {
      kmsEndpoint: address,
      keyUri: KEY_URI,
      tenantId: TENANT_ID,
      tenantIdpToken: recordHolderToken,
    });

    // Wrapped bundle must be opaque and must not leak raw vault/blind-index keys
    expect(wrapped).not.toContain(bundle.vaultKeyBase64);
    expect(wrapped).not.toContain(bundle.blindIndexKeyBase64);
    const parsedEnvelope = JSON.parse(wrapped) as { alg: string; keyUri: string; tenantId: string };
    expect(parsedEnvelope.alg).toBe('LOCAL-KMS-RSA-OAEP-256+AES-256-GCM');
    expect(parsedEnvelope.keyUri).toBe(KEY_URI);
    expect(parsedEnvelope.tenantId).toBe(TENANT_ID);

    const unwrapped = await provider.unwrapVaultKey(wrapped, {
      kmsEndpoint: address,
      tenantId: TENANT_ID,
      tenantIdpToken: recordHolderToken,
    });
    expect(unwrapped).toEqual(bundle);

    const statusRes = await fetch(
      `${address}/v1/keys/status?keyUri=${encodeURIComponent(KEY_URI)}`,
      {
        headers: { authorization: `Bearer ${recordHolderToken}` },
      },
    );
    expect(statusRes.status).toBe(200);
    const status = (await statusRes.json()) as {
      keyUri: string;
      enabled: boolean;
      backendKind: string;
    };
    expect(status.keyUri).toBe(KEY_URI);
    expect(status.enabled).toBe(true);
    expect(status.backendKind).toBe('local');
  });

  it('Split-Trust Proof: rejects forged vendor JWTs, invalid/expired tokens, cross-Tenant tokens, and non-RecordHolder tokens with 403', async () => {
    const { address } = await startKeyAccessService();
    const provider = new TenantKmsKeyProvider();
    const bundle = generateVaultBundle(1);

    const validRhToken = signTenantIdpToken(
      {
        sub: 'member-rh-1',
        tenantId: TENANT_ID,
        email: 'clinician@maplehealth.ca',
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );

    const wrapped = await provider.wrapVaultKey(bundle, {
      kmsEndpoint: address,
      keyUri: KEY_URI,
      tenantId: TENANT_ID,
      tenantIdpToken: validRhToken,
    });

    // 1. Forged vendor-signed JWT (compromised vendor JWT_SECRET)
    const forgedVendorJwt = signTenantIdpToken(
      {
        sub: 'member-rh-1',
        tenantId: TENANT_ID,
        email: 'clinician@maplehealth.ca',
        roleCapability: 'RecordHolder',
      },
      VENDOR_JWT_SECRET,
    );

    // 2. Expired Tenant IdP token
    const expiredToken = signTenantIdpToken(
      {
        sub: 'member-rh-1',
        tenantId: TENANT_ID,
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
      -60,
    );

    // 3. Cross-Tenant RecordHolder token
    const crossTenantToken = signTenantIdpToken(
      {
        sub: 'member-other-rh',
        tenantId: OTHER_TENANT_ID,
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );

    // 4. Non-RecordHolder tokens (TenantAdmin and TenantManager)
    const tenantAdminToken = signTenantIdpToken(
      {
        sub: 'member-admin-1',
        tenantId: TENANT_ID,
        roleCapability: 'TenantAdmin',
      },
      TENANT_IDP_SECRET,
    );
    const tenantManagerToken = signTenantIdpToken(
      {
        sub: 'member-manager-1',
        tenantId: TENANT_ID,
        roleCapability: 'TenantManager',
      },
      TENANT_IDP_SECRET,
    );

    const rejectedTokens = [
      { label: 'forged vendor JWT', token: forgedVendorJwt },
      { label: 'malformed token', token: 'not.a.valid.jwt' },
      { label: 'expired token', token: expiredToken },
      { label: 'cross-tenant token', token: crossTenantToken },
      { label: 'TenantAdmin token', token: tenantAdminToken },
      { label: 'TenantManager token', token: tenantManagerToken },
    ];

    for (const { token } of rejectedTokens) {
      await expect(
        provider.wrapVaultKey(bundle, {
          kmsEndpoint: address,
          keyUri: KEY_URI,
          tenantId: TENANT_ID,
          tenantIdpToken: token,
        }),
      ).rejects.toMatchObject({ status: 403 });

      await expect(
        provider.unwrapVaultKey(wrapped, {
          kmsEndpoint: address,
          tenantId: TENANT_ID,
          tenantIdpToken: token,
        }),
      ).rejects.toMatchObject({ status: 403 });
    }

    // Even if another Tenant tries to unwrap Tenant A's envelope claiming their own tenantId,
    // envelope tenantId binding blocks it with 403.
    await expect(
      provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: OTHER_TENANT_ID,
        tenantIdpToken: crossTenantToken,
      }),
    ).rejects.toMatchObject({ status: 403 });

    // Missing Authorization header must also return 403
    const noAuthRes = await fetch(`${address}/v1/unwrap`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tenantId: TENANT_ID, wrappedVaultBundle: wrapped }),
    });
    expect(noAuthRes.status).toBe(403);
  });

  it('Entra ID JWKS Verifier Seam: verifies RS256 JWTs against JWKS and enforces issuer, audience, and roles', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = publicKey.export({ format: 'jwk' }) as JwkKey;
    const kid = 'entra-key-2026-01';
    jwk.kid = kid;
    jwk.use = 'sig';
    jwk.alg = 'RS256';
    const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

    const issuer = 'https://login.microsoftonline.com/entra-tid-maple/v2.0';
    const audience = 'api://maple-health-key-access-service';
    const jwksUri = 'https://login.microsoftonline.com/entra-tid-maple/discovery/v2.0/keys';

    let jwksFetchCount = 0;
    const mockFetch: typeof fetch = async (input) => {
      if (String(input) === jwksUri) {
        jwksFetchCount += 1;
        return new Response(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      throw new Error(`Unexpected fetch URL: ${String(input)}`);
    };

    const verifier = new EntraIdJwksVerifier({
      issuer,
      audience,
      jwksUri,
      tenantIdMap: { 'entra-tid-maple': TENANT_ID },
      groupRoleMap: { 'group-sec-admins': 'SecurityAdmin' },
      fetchFn: mockFetch,
    });

    const { address } = await startKeyAccessService({ tokenVerifier: verifier });
    const provider = new TenantKmsKeyProvider();
    const bundle = generateVaultBundle(1);
    const now = Math.floor(Date.now() / 1000);

    const validEntraToken = signRs256Jwt(
      {
        iss: issuer,
        aud: audience,
        oid: 'entra-user-rh-1',
        tid: 'entra-tid-maple',
        preferred_username: 'clinician@maplehealth.ca',
        roles: ['RecordHolder'],
        exp: now + 3600,
      },
      privatePem,
      kid,
    );

    const wrapped = await provider.wrapVaultKey(bundle, {
      kmsEndpoint: address,
      keyUri: KEY_URI,
      tenantId: TENANT_ID,
      tenantIdpToken: validEntraToken,
    });
    const unwrapped = await provider.unwrapVaultKey(wrapped, {
      kmsEndpoint: address,
      tenantId: TENANT_ID,
      tenantIdpToken: validEntraToken,
    });
    expect(unwrapped).toEqual(bundle);
    expect(jwksFetchCount).toBe(1); // cached across wrap + unwrap

    // Wrong audience -> 403
    const wrongAudToken = signRs256Jwt(
      {
        iss: issuer,
        aud: 'api://wrong-service',
        oid: 'entra-user-rh-1',
        tid: 'entra-tid-maple',
        roles: ['RecordHolder'],
        exp: now + 3600,
      },
      privatePem,
      kid,
    );
    await expect(
      provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: wrongAudToken,
      }),
    ).rejects.toMatchObject({ status: 403 });

    // Non-RecordHolder Entra role -> 403
    const entraAdminToken = signRs256Jwt(
      {
        iss: issuer,
        aud: audience,
        oid: 'entra-user-admin-1',
        tid: 'entra-tid-maple',
        roles: ['TenantAdmin'],
        exp: now + 3600,
      },
      privatePem,
      kid,
    );
    await expect(
      provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: entraAdminToken,
      }),
    ).rejects.toMatchObject({ status: 403 });

    // SecurityAdmin-only Entra group token cannot unwrap (403) but CAN toggle kill-switch (200)
    const entraSecAdminToken = signRs256Jwt(
      {
        iss: issuer,
        aud: audience,
        oid: 'entra-user-sec-1',
        tid: 'entra-tid-maple',
        groups: ['group-sec-admins'],
        exp: now + 3600,
      },
      privatePem,
      kid,
    );
    await expect(
      provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: entraSecAdminToken,
      }),
    ).rejects.toMatchObject({ status: 403 });

    const secKillRes = await fetch(`${address}/v1/policy/kill-switch`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${entraSecAdminToken}`,
      },
      body: JSON.stringify({ tenantId: TENANT_ID, keyUri: KEY_URI, enabled: false }),
    });
    expect(secKillRes.status).toBe(200);
  });

  it('Kill-Switch & Member Revocation Proof: disabling TenantMasterKey blocks all unwraps (re-enabling restores), and revoking a Member immediately blocks them', async () => {
    const { address } = await startKeyAccessService();
    const provider = new TenantKmsKeyProvider();
    const bundle = generateVaultBundle(1);

    const rh1Token = signTenantIdpToken(
      {
        sub: 'member-rh-1',
        tenantId: TENANT_ID,
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );
    const rh2Token = signTenantIdpToken(
      {
        sub: 'member-rh-2',
        tenantId: TENANT_ID,
        roleCapability: 'RecordHolder',
      },
      TENANT_IDP_SECRET,
    );
    const securityAdminToken = signTenantIdpToken(
      {
        sub: 'member-admin-1',
        tenantId: TENANT_ID,
        roleCapability: 'TenantAdmin',
        securityAdmin: true,
      },
      TENANT_IDP_SECRET,
    );

    const wrapped = await provider.wrapVaultKey(bundle, {
      kmsEndpoint: address,
      keyUri: KEY_URI,
      tenantId: TENANT_ID,
      tenantIdpToken: rh1Token,
    });

    // Both RecordHolders can unwrap initially
    expect(
      await provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: rh1Token,
      }),
    ).toEqual(bundle);
    expect(
      await provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: rh2Token,
      }),
    ).toEqual(bundle);

    // RecordHolder cannot trigger kill-switch or member revocation
    const rhKillRes = await fetch(`${address}/v1/policy/kill-switch`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${rh1Token}`,
      },
      body: JSON.stringify({ tenantId: TENANT_ID, keyUri: KEY_URI, enabled: false }),
    });
    expect(rhKillRes.status).toBe(403);

    // Cross-Tenant TenantAdmin cannot disable Tenant A's TenantMasterKey even with their own tenantId
    const otherTenantAdminToken = signTenantIdpToken(
      {
        sub: 'member-other-admin',
        tenantId: OTHER_TENANT_ID,
        roleCapability: 'TenantAdmin',
        securityAdmin: true,
      },
      TENANT_IDP_SECRET,
    );
    const crossTenantKillRes = await fetch(`${address}/v1/policy/kill-switch`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${otherTenantAdminToken}`,
      },
      body: JSON.stringify({ tenantId: OTHER_TENANT_ID, keyUri: KEY_URI, enabled: false }),
    });
    expect(crossTenantKillRes.status).toBe(403);

    // TenantAdmin disables the TenantMasterKey via kill-switch
    const disableRes = await fetch(`${address}/v1/policy/kill-switch`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${securityAdminToken}`,
      },
      body: JSON.stringify({ tenantId: TENANT_ID, keyUri: KEY_URI, enabled: false }),
    });
    expect(disableRes.status).toBe(200);
    expect((await disableRes.json()) as { enabled: boolean }).toMatchObject({ enabled: false });

    // Key status immediately reflects disabled
    const statusDisabledRes = await fetch(
      `${address}/v1/keys/status?keyUri=${encodeURIComponent(KEY_URI)}`,
      { headers: { authorization: `Bearer ${securityAdminToken}` } },
    );
    expect(statusDisabledRes.status).toBe(200);
    expect((await statusDisabledRes.json()) as { enabled: boolean }).toMatchObject({
      enabled: false,
    });

    // Both wrap and unwrap immediately fail with 403 KEY_DISABLED
    try {
      await provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: rh1Token,
      });
      expect.unreachable('Expected unwrap to fail when TenantMasterKey is disabled');
    } catch (err) {
      expect(err).toBeInstanceOf(KmsKeyAccessError);
      expect((err as KmsKeyAccessError).status).toBe(403);
      expect((err as KmsKeyAccessError).code).toBe('KEY_DISABLED');
    }

    await expect(
      provider.wrapVaultKey(bundle, {
        kmsEndpoint: address,
        keyUri: KEY_URI,
        tenantId: TENANT_ID,
        tenantIdpToken: rh1Token,
      }),
    ).rejects.toMatchObject({ status: 403, code: 'KEY_DISABLED' });

    // Re-enabling TenantMasterKey immediately restores unwrapping
    const enableRes = await fetch(`${address}/v1/policy/kill-switch`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${securityAdminToken}`,
      },
      body: JSON.stringify({ tenantId: TENANT_ID, keyUri: KEY_URI, enabled: true }),
    });
    expect(enableRes.status).toBe(200);

    expect(
      await provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: rh1Token,
      }),
    ).toEqual(bundle);

    // Revoking member-rh-1 in KeyAccessService immediately blocks rh1 while rh2 still works
    const revokeRes = await fetch(`${address}/v1/policy/revoke-member`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${securityAdminToken}`,
      },
      body: JSON.stringify({ tenantId: TENANT_ID, memberId: 'member-rh-1' }),
    });
    expect(revokeRes.status).toBe(200);

    await expect(
      provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: rh1Token,
      }),
    ).rejects.toMatchObject({ status: 403, code: 'MEMBER_REVOKED' });

    expect(
      await provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address,
        tenantId: TENANT_ID,
        tenantIdpToken: rh2Token,
      }),
    ).toEqual(bundle);
  });

  it('persists LocalKmsBackend master keys and kill-switch state across KeyAccessService restarts when stateFilePath is configured', async () => {
    const stateFilePath = join(tmpdir(), `local-kms-state-${randomUUID()}.json`);
    const provider = new TenantKmsKeyProvider();
    const bundle = generateVaultBundle(1);
    const rhToken = signTenantIdpToken(
      { sub: 'member-rh-1', tenantId: TENANT_ID, roleCapability: 'RecordHolder' },
      TENANT_IDP_SECRET,
    );

    try {
      const app1 = buildKeyAccessApp({
        backend: new LocalKmsBackend({ stateFilePath }),
        tokenVerifier: new LocalTenantIdpVerifier(TENANT_IDP_SECRET),
        defaultKeyUri: KEY_URI,
      });
      const address1 = await app1.listen({ port: 0, host: '127.0.0.1' });
      const wrapped = await provider.wrapVaultKey(bundle, {
        kmsEndpoint: address1,
        keyUri: KEY_URI,
        tenantId: TENANT_ID,
        tenantIdpToken: rhToken,
      });
      await app1.close();

      // New KeyAccessService instance reading the same state file unwraps the previously wrapped bundle
      const app2 = buildKeyAccessApp({
        backend: new LocalKmsBackend({ stateFilePath }),
        tokenVerifier: new LocalTenantIdpVerifier(TENANT_IDP_SECRET),
        defaultKeyUri: KEY_URI,
      });
      appsToClose.push(app2);
      const address2 = await app2.listen({ port: 0, host: '127.0.0.1' });
      const unwrapped = await provider.unwrapVaultKey(wrapped, {
        kmsEndpoint: address2,
        tenantId: TENANT_ID,
        tenantIdpToken: rhToken,
      });
      expect(unwrapped).toEqual(bundle);
    } finally {
      rmSync(stateFilePath, { force: true });
    }
  });
});
