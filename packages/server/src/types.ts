export type RoleCapability = 'RecordHolder' | 'TenantAdmin' | 'TenantManager';

export type KeyProviderKind = 'client-asymmetric' | 'tenant-kms';

export interface MemberCredentialPayload {
  email: string;
  kdfSaltBase64: string;
  authKeyBase64: string;
  publicKeyBase64: string;
  encryptedPrivateKeyBase64: string;
  privateKeyIvBase64: string;
}

export interface LookupMemberRow {
  member_id: string;
  tenant_id: string;
  kdf_salt: string;
  auth_hash: string;
  public_key: string;
  encrypted_private_key: string;
  private_key_iv: string;
  role_id: string;
  role_capability: RoleCapability;
  role_display_name: string;
  active: boolean;
}
