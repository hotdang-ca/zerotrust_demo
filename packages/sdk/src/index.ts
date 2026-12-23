export {
  ApiError,
  ZeroTrustClient,
  prepareMemberCredentials,
  type TenantIdpTokenSource,
  type ZeroTrustClientOptions,
} from './client.js';
export {
  ClientAsymmetricKeyProvider,
  type AsymmetricUnwrapCredentials,
  type AsymmetricWrapTarget,
  type KeyWrappingProvider,
} from './crypto/key-provider.js';
export {
  KmsKeyAccessError,
  TenantKmsKeyProvider,
  type KmsUnwrapCredentials,
  type KmsWrapTarget,
} from './crypto/kms-key-provider.js';
export { computeEmployeeBlindIndex } from './crypto/blind-index.js';
export {
  buildHealthRecordDekAad,
  buildHealthRecordVersionAad,
  decryptHealthRecordVersion,
  encryptHealthRecordVersion,
  generateRecordDek,
  unwrapRecordDek,
  wrapRecordDek,
} from './crypto/envelope.js';
export { combineShares, splitSecret } from './crypto/shamir.js';
export { aesGcmDecryptJson, aesGcmEncryptJson } from './crypto/symmetric.js';
export { deriveSplitKeys, type SplitPasswordKeys } from './crypto/kdf.js';
export {
  generateVaultBundle,
  rotateVaultBundle,
  unwrapVaultBundleWithRecoveryKey,
  wrapVaultBundleWithRecoveryKey,
} from './crypto/vault.js';
export type {
  AuditAction,
  AuditEntriesResponse,
  AuditEntrySummary,
  AuditVerificationResult,
  AuthenticatedSession,
  CreateEmployeeInput,
  CreateHealthRecordInput,
  CreateMemberInput,
  DecryptedHealthRecord,
  DecryptedHealthRecordVersion,
  EmployeeSummary,
  EncryptedHealthRecord,
  EncryptedHealthRecordVersion,
  HealthRecordPayload,
  KeyProviderKind,
  MemberSummary,
  OnboardTenantInput,
  OnboardTenantKmsConfig,
  OnboardTenantResult,
  PreparedMemberCredentials,
  RecoverVaultKeyInput,
  RecoveryShare,
  RecoverySlotContext,
  RoleCapability,
  RoleSummary,
  RotationRecipient,
  RotationRecordEntry,
  ShredHealthRecordResult,
  ShredTenantResult,
  SignedAuditCheckpoint,
  TamperAuditInput,
  TamperAuditMode,
  TamperAuditResult,
  TenantSummary,
  TenantVaultBundle,
  VaultKeyGrantResult,
  VaultKeyRecoveryResult,
  VaultKeyRotationResult,
  VaultRotationContext,
  VendorDbHealthRecordRow,
  VendorDbHealthRecordVersionRow,
  VendorDbMemberRow,
  VendorDbVaultKeyRow,
  VendorDbView,
} from './types.js';
