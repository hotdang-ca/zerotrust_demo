export type RoleCapability = 'RecordHolder' | 'TenantAdmin' | 'TenantManager';

export type KeyProviderKind = 'client-asymmetric' | 'tenant-kms';

export type RecoveryShare = string & { readonly __brand: 'RecoveryShare' };

export interface PreparedMemberCredentials {
  kdfSaltBase64: string;
  authKeyBase64: string;
  publicKeyBase64: string;
  encryptedPrivateKeyBase64: string;
  privateKeyIvBase64: string;
}

export interface TenantSummary {
  id: string;
  name: string;
  currentVaultEpoch: number;
  rotationRequired: boolean;
  shreddedAt: string | null;
  keyProviderKind: KeyProviderKind;
  kmsEndpoint: string | null;
  kmsKeyUri: string | null;
}

export interface RoleSummary {
  id: string;
  capability: RoleCapability;
  displayName: string;
}

export interface MemberSummary {
  id: string;
  tenantId: string;
  email: string;
  roleId: string;
  roleCapability: RoleCapability;
  roleDisplayName: string;
  publicKey: string;
  active: boolean;
}

export interface TenantVaultBundle {
  epoch: number;
  vaultKeyBase64: string;
  blindIndexKeyBase64: string;
}

export interface OnboardTenantKmsConfig {
  kmsEndpoint: string;
  kmsKeyUri: string;
  tenantIdpToken: string;
}

export interface OnboardTenantInput {
  tenantId?: string;
  tenantName: string;
  keyProviderKind?: KeyProviderKind;
  kms?: OnboardTenantKmsConfig;
  admin: { email: string; password: string };
  recordHolder: { email: string; password: string };
}

export interface OnboardTenantResult {
  tenant: TenantSummary;
  roles: RoleSummary[];
  admin: MemberSummary;
  recordHolder: MemberSummary;
  recoveryShares: RecoveryShare[];
  vaultBundle: TenantVaultBundle;
}

export interface AuthenticatedSession {
  token: string;
  member: MemberSummary;
  privateKey: CryptoKey;
}

export interface CreateMemberInput {
  email: string;
  password: string;
  roleCapability: RoleCapability;
}

export interface VaultKeyGrantResult {
  memberId: string;
  epoch: number;
}

export interface RotationRecipient {
  memberId: string;
  email: string;
  publicKey: string;
}

export interface RotationRecordEntry {
  id: string;
  wrappedDek: string;
  vaultKeyEpoch: number;
}

export interface VaultRotationContext {
  currentEpoch: number;
  rotationRequired: boolean;
  keyProviderKind?: KeyProviderKind;
  kmsEndpoint?: string | null;
  kmsKeyUri?: string | null;
  activeRecordHolders: RotationRecipient[];
  recordsToRewrap: RotationRecordEntry[];
}

export interface VaultKeyRotationResult {
  epoch: number;
  rotationRequired: boolean;
  rewrappedRecordCount: number;
  recipientCount: number;
  recoveryShares: RecoveryShare[];
}

export interface RecoverySlotContext {
  currentEpoch: number;
  rotationRequired: boolean;
  recoveryWrappedVaultBundle: string;
  activeRecordHolders: RotationRecipient[];
  recordsToRewrap: RotationRecordEntry[];
}

export interface RecoverVaultKeyInput {
  recoveryShares: readonly RecoveryShare[];
  targetMemberId: string;
}

export interface VaultKeyRecoveryResult {
  epoch: number;
  targetMemberId: string;
  rotationRequired: boolean;
  rewrappedRecordCount: number;
  recoveryShares: RecoveryShare[];
}

export interface CreateEmployeeInput {
  employeeCode: string;
  fullName: string;
}

export interface EmployeeSummary {
  id: string;
  tenantId: string;
  employeeCode: string;
  fullName: string;
  createdAt: string;
}

export interface HealthRecordPayload {
  summary: string;
  notes: string;
  riskLevel?: 'low' | 'moderate' | 'high';
  metadata?: Record<string, string>;
}

export interface CreateHealthRecordInput {
  employeeId: string;
  payload: HealthRecordPayload;
}

export interface EncryptedHealthRecordVersion {
  id: string;
  versionNumber: number;
  ciphertext: string;
  iv: string;
  createdByMemberId: string;
  createdAt: string;
}

export interface EncryptedHealthRecord {
  id: string;
  tenantId: string;
  employeeBlindIndex: string;
  wrappedDek: string | null;
  vaultKeyEpoch: number;
  shreddedAt: string | null;
  createdAt: string;
  versions: EncryptedHealthRecordVersion[];
}

export interface DecryptedHealthRecordVersion {
  id: string;
  versionNumber: number;
  payload: HealthRecordPayload;
  createdByMemberId: string;
  createdAt: string;
}

export interface DecryptedHealthRecord {
  id: string;
  tenantId: string;
  employeeBlindIndex: string;
  vaultKeyEpoch: number;
  shreddedAt: string | null;
  createdAt: string;
  versions: DecryptedHealthRecordVersion[];
}

export interface ShredHealthRecordResult {
  id: string;
  tenantId: string;
  shreddedAt: string;
}

export interface ShredTenantResult {
  tenantId: string;
  shreddedAt: string;
  destroyedVaultKeyCount: number;
  shreddedRecordCount: number;
}

export type AuditAction =
  'READ' | 'WRITE' | 'SHRED' | 'KEY_GRANT' | 'KEY_REVOKE' | 'KEY_ROTATE' | 'RECOVERY' | 'DENIED';

export interface AuditEntrySummary {
  id: string;
  tenantId: string;
  sequenceNumber: number;
  actorMemberId: string | null;
  actorRoleCapability: RoleCapability | null;
  action: string;
  targetType: string;
  targetId: string | null;
  outcome: string;
  prevHash: string;
  entryHash: string;
  createdAt: string;
}

export interface SignedAuditCheckpoint {
  tenantId: string;
  sequenceNumber: number;
  entryHash: string;
  timestamp: string;
  signatureBase64: string;
  publicKeyBase64: string;
}

export interface AuditEntriesResponse {
  entries: AuditEntrySummary[];
  latestCheckpoint: SignedAuditCheckpoint | null;
}

export interface AuditVerificationResult {
  valid: boolean;
  chainValid: boolean;
  checkpointValid: boolean;
  entryCount: number;
  latestSequenceNumber: number;
  latestEntryHash: string | null;
  brokenSequenceNumber: number | null;
  checkpoint: SignedAuditCheckpoint | null;
  issues: string[];
}

export type TamperAuditMode = 'single-row' | 'full-chain-rewrite';

export interface TamperAuditInput {
  mode: TamperAuditMode;
  sequenceNumber?: number;
  newOutcome?: string;
  newAction?: string;
}

export interface TamperAuditResult {
  tampered: boolean;
  mode: TamperAuditMode;
  tenantId: string;
  sequenceNumber: number;
  rewrittenCount: number;
}

export interface VendorDbHealthRecordRow {
  id: string;
  employeeBlindIndex: string;
  wrappedDek: string | null;
  vaultKeyEpoch: number;
  shreddedAt: string | null;
  createdAt: string;
}

export interface VendorDbHealthRecordVersionRow {
  id: string;
  healthRecordId: string;
  versionNumber: number;
  ciphertext: string;
  iv: string;
  createdByMemberId: string;
  createdAt: string;
}

export interface VendorDbVaultKeyRow {
  id: string;
  epoch: number;
  memberId: string | null;
  isRecoverySlot: boolean;
  isKmsSlot: boolean;
  wrappedVaultBundle: string;
  createdAt: string;
}

export interface VendorDbMemberRow {
  id: string;
  email: string;
  roleId: string;
  active: boolean;
  kdfSalt: string;
  authHash: string;
  encryptedPrivateKey: string;
  privateKeyIv: string;
}

export interface VendorDbView {
  tenant: TenantSummary;
  healthRecords: VendorDbHealthRecordRow[];
  healthRecordVersions: VendorDbHealthRecordVersionRow[];
  tenantVaultKeys: VendorDbVaultKeyRow[];
  members: VendorDbMemberRow[];
}
