import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildKeyAccessApp, type KeyAccessServiceOptions } from './app.js';
import {
  EntraIdJwksVerifier,
  LocalTenantIdpVerifier,
  signTenantIdpToken,
  type EntraEntitlement,
  type EntraIdJwksVerifierOptions,
  type JwkKey,
} from './auth/tenant-token-verifier.js';
import { LocalKmsBackend, type LocalKmsBackendOptions } from './backends/local-kms-backend.js';
import {
  KmsKeyDisabledError,
  type KmsBackend,
  type KmsBackendKind,
  type KmsKeyStatus,
  type KmsWrapAlgorithm,
  type KmsWrappedVaultEnvelope,
  type TenantIdpClaims,
  type TenantTokenVerifier,
} from './types.js';

export {
  EntraIdJwksVerifier,
  KmsKeyDisabledError,
  LocalKmsBackend,
  LocalTenantIdpVerifier,
  buildKeyAccessApp,
  signTenantIdpToken,
};
export type {
  EntraEntitlement,
  EntraIdJwksVerifierOptions,
  JwkKey,
  KeyAccessServiceOptions,
  KmsBackend,
  KmsBackendKind,
  KmsKeyStatus,
  KmsWrapAlgorithm,
  KmsWrappedVaultEnvelope,
  LocalKmsBackendOptions,
  TenantIdpClaims,
  TenantTokenVerifier,
};

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const defaultStatePath = resolve(currentDir, '../../../.zerotrust-data/local-kms-state.json');
  const port = Number.parseInt(process.env.KMS_PORT ?? '3002', 10);
  const tenantIdpSecret =
    process.env.TENANT_IDP_JWT_SECRET ?? 'dev-tenant-idp-secret-separate-from-vendor';
  const defaultKeyUri =
    process.env.KMS_DEFAULT_KEY_URI ?? 'local://maple-health/tenant-master-key-v1';
  const stateFilePath = process.env.KMS_STATE_FILE ?? defaultStatePath;

  const app = buildKeyAccessApp({
    backend: new LocalKmsBackend({ stateFilePath }),
    tokenVerifier: new LocalTenantIdpVerifier(tenantIdpSecret),
    defaultKeyUri,
  });

  app
    .listen({ port, host: '127.0.0.1' })
    .then((address) => {
      console.log(`KeyAccessService (local KMS) listening at ${address}`);
    })
    .catch((err) => {
      console.error('Failed to start KeyAccessService:', err);
      process.exitCode = 1;
    });
}
