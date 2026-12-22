export { ApiError, ZeroTrustClient, prepareMemberCredentials } from './client.js';
export {
  ClientAsymmetricKeyProvider,
  type AsymmetricUnwrapCredentials,
  type AsymmetricWrapTarget,
  type KeyWrappingProvider,
} from './crypto/key-provider.js';
export { combineShares, splitSecret } from './crypto/shamir.js';
export { aesGcmDecryptJson, aesGcmEncryptJson } from './crypto/symmetric.js';
export { deriveSplitKeys, type SplitPasswordKeys } from './crypto/kdf.js';
export {
  generateVaultBundle,
  unwrapVaultBundleWithRecoveryKey,
  wrapVaultBundleWithRecoveryKey,
} from './crypto/vault.js';
export type {
  AuthenticatedSession,
  MemberSummary,
  OnboardTenantInput,
  OnboardTenantResult,
  PreparedMemberCredentials,
  RecoveryShare,
  RoleCapability,
  RoleSummary,
  TenantSummary,
  TenantVaultBundle,
} from './types.js';
