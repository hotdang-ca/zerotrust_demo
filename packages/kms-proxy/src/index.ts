import { existsSync } from 'node:fs';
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
import {
  AzureKeyVaultBackend,
  parseAzureKeyUri,
  type AzureCryptographyClientLike,
  type AzureKeyClientLike,
  type AzureKeyVaultBackendOptions,
  type AzureKeyVaultClientFactory,
  type ParsedAzureKeyUri,
} from './backends/azure-key-vault-backend.js';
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
  AzureKeyVaultBackend,
  EntraIdJwksVerifier,
  KmsKeyDisabledError,
  LocalKmsBackend,
  LocalTenantIdpVerifier,
  buildKeyAccessApp,
  parseAzureKeyUri,
  signTenantIdpToken,
};
export type {
  AzureCryptographyClientLike,
  AzureKeyClientLike,
  AzureKeyVaultBackendOptions,
  AzureKeyVaultClientFactory,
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
  ParsedAzureKeyUri,
  TenantIdpClaims,
  TenantTokenVerifier,
};

export interface KmsBackendEnvOptions {
  defaultStateFilePath?: string;
}

export function createKmsBackendFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  options?: KmsBackendEnvOptions,
): KmsBackend {
  const configured = env.KMS_BACKEND?.trim().toLowerCase();

  let backendKind: KmsBackendKind;
  if (configured === 'azure-key-vault' || configured === 'azure') {
    backendKind = 'azure-key-vault';
  } else if (configured === 'local') {
    backendKind = 'local';
  } else if (configured && configured.length > 0) {
    throw new Error(
      `Unsupported KMS_BACKEND "${env.KMS_BACKEND}". Expected "local" or "azure-key-vault".`,
    );
  } else if (env.AZURE_KEY_VAULT_KEY_URI && env.AZURE_KEY_VAULT_KEY_URI.trim().length > 0) {
    backendKind = 'azure-key-vault';
  } else {
    backendKind = 'local';
  }

  if (backendKind === 'azure-key-vault') {
    return new AzureKeyVaultBackend({
      tenantId: env.AZURE_TENANT_ID,
      clientId: env.AZURE_CLIENT_ID,
      clientSecret: env.AZURE_CLIENT_SECRET,
    });
  }

  return new LocalKmsBackend({
    stateFilePath: env.KMS_STATE_FILE ?? options?.defaultStateFilePath,
  });
}

export function resolveDefaultKeyUriFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  backendKind: KmsBackendKind = 'local',
): string | undefined {
  if (env.KMS_DEFAULT_KEY_URI && env.KMS_DEFAULT_KEY_URI.trim().length > 0) {
    return env.KMS_DEFAULT_KEY_URI.trim();
  }
  if (backendKind === 'azure-key-vault') {
    const azureUri = env.AZURE_KEY_VAULT_KEY_URI?.trim();
    return azureUri && azureUri.length > 0 ? azureUri : undefined;
  }
  return 'local://maple-health/tenant-master-key-v1';
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const repoRoot = resolve(currentDir, '../../..');
  const envFile = resolve(repoRoot, '.env');
  if (existsSync(envFile) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(envFile);
  }

  const defaultStatePath = resolve(repoRoot, '.zerotrust-data/local-kms-state.json');
  const port = Number.parseInt(process.env.KMS_PORT ?? '3002', 10);
  const tenantIdpSecret =
    process.env.TENANT_IDP_JWT_SECRET ?? 'dev-tenant-idp-secret-separate-from-vendor';
  const backend = createKmsBackendFromEnv(process.env, {
    defaultStateFilePath: defaultStatePath,
  });
  const defaultKeyUri = resolveDefaultKeyUriFromEnv(process.env, backend.kind);

  const app = buildKeyAccessApp({
    backend,
    tokenVerifier: new LocalTenantIdpVerifier(tenantIdpSecret),
    defaultKeyUri,
  });

  app
    .listen({ port, host: '127.0.0.1' })
    .then((address) => {
      console.log(`KeyAccessService (${backend.kind}) listening at ${address}`);
    })
    .catch((err) => {
      console.error('Failed to start KeyAccessService:', err);
      process.exitCode = 1;
    });
}
