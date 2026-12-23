import type { RoleCapability } from '@zerotrust/sdk';

export type KmsBackendKind = 'local' | 'azure-key-vault';

export type KmsWrapAlgorithm =
  'LOCAL-KMS-RSA-OAEP-256+AES-256-GCM' | 'AZURE-KV-RSA-OAEP-256+AES-256-GCM';

export interface KmsKeyStatus {
  keyUri: string;
  enabled: boolean;
  backendKind: KmsBackendKind;
  algorithm: KmsWrapAlgorithm;
}

export class KmsKeyDisabledError extends Error {
  readonly code = 'KEY_DISABLED';
  readonly keyUri: string;

  constructor(keyUri: string, message?: string) {
    super(message ?? `TenantMasterKey is disabled: ${keyUri}`);
    this.name = 'KmsKeyDisabledError';
    this.keyUri = keyUri;
  }
}

export interface KmsBackend {
  readonly kind: KmsBackendKind;
  readonly wrapAlgorithm: KmsWrapAlgorithm;
  wrapKey(keyUri: string, plaintextKey: Uint8Array): Promise<Uint8Array>;
  unwrapKey(keyUri: string, wrappedKey: Uint8Array): Promise<Uint8Array>;
  getKeyStatus(keyUri: string): Promise<KmsKeyStatus>;
  setKeyEnabled(keyUri: string, enabled: boolean): Promise<KmsKeyStatus>;
}

export interface TenantIdpClaims {
  sub: string;
  tenantId: string;
  email?: string;
  roleCapability?: RoleCapability;
  securityAdmin?: boolean;
  iss?: string;
  aud?: string;
  exp: number;
}

export interface TenantTokenVerifier {
  verify(token: string): Promise<TenantIdpClaims | null>;
}

export interface KmsWrappedVaultEnvelope {
  v: 1;
  alg: KmsWrapAlgorithm;
  keyUri: string;
  tenantId: string;
  encryptedKey: string;
  iv: string;
  ciphertext: string;
}
