import {
  decryptPrivateKey,
  encryptPrivateKey,
  generateMemberKeypair,
} from './crypto/asymmetric.js';
import { computeEmployeeBlindIndex } from './crypto/blind-index.js';
import { fromBase64, randomBytes, toBase64 } from './crypto/encoding.js';
import {
  decryptHealthRecordVersion,
  encryptHealthRecordVersion,
  generateRecordDek,
  unwrapRecordDek,
  wrapRecordDek,
} from './crypto/envelope.js';
import { deriveSplitKeys } from './crypto/kdf.js';
import { ClientAsymmetricKeyProvider, type KeyWrappingProvider } from './crypto/key-provider.js';
import { TenantKmsKeyProvider } from './crypto/kms-key-provider.js';
import { combineShares, splitSecret } from './crypto/shamir.js';
import {
  generateVaultBundle,
  rotateVaultBundle,
  unwrapVaultBundleWithRecoveryKey,
  wrapVaultBundleWithRecoveryKey,
} from './crypto/vault.js';
import type {
  AuditEntriesResponse,
  AuditVerificationResult,
  AuthenticatedSession,
  CreateEmployeeInput,
  CreateHealthRecordInput,
  CreateMemberInput,
  DecryptedHealthRecord,
  EmployeeSummary,
  EncryptedHealthRecord,
  HealthRecordPayload,
  KeyProviderKind,
  MemberSummary,
  OnboardTenantInput,
  OnboardTenantResult,
  PreparedMemberCredentials,
  RecoverVaultKeyInput,
  RecoveryShare,
  RecoverySlotContext,
  RoleCapability,
  RoleSummary,
  ShredHealthRecordResult,
  ShredTenantResult,
  TamperAuditInput,
  TamperAuditResult,
  TenantSummary,
  TenantVaultBundle,
  VaultKeyGrantResult,
  VaultKeyRecoveryResult,
  VaultKeyRotationResult,
  VaultRotationContext,
  VendorDbView,
} from './types.js';

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

async function requestJson<T>(baseUrl: string, path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${baseUrl}${path}`, {
    ...init,
    headers: {
      ...(init.body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(init.headers ?? {}),
    },
  });

  if (!response.ok) {
    const text = await response.text();
    let message = text;
    try {
      const parsed = JSON.parse(text) as { error?: string; message?: string };
      message = parsed.error ?? parsed.message ?? text;
    } catch {
      // keep raw text
    }
    throw new ApiError(response.status, message);
  }

  return (await response.json()) as T;
}

export async function prepareMemberCredentials(
  password: string,
): Promise<PreparedMemberCredentials> {
  const salt = randomBytes(16);
  const { authKeyBase64, privateKeyKek } = await deriveSplitKeys(password, salt);
  const keypair = await generateMemberKeypair();
  const encrypted = await encryptPrivateKey(keypair.privateKeyPkcs8, privateKeyKek);

  return {
    kdfSaltBase64: toBase64(salt),
    authKeyBase64,
    publicKeyBase64: keypair.publicKeyBase64,
    encryptedPrivateKeyBase64: encrypted.encryptedPrivateKeyBase64,
    privateKeyIvBase64: encrypted.ivBase64,
  };
}

export type TenantIdpTokenSource = string | (() => string | Promise<string>);

export interface ZeroTrustClientOptions {
  keyProvider?: KeyWrappingProvider;
  kmsKeyProvider?: TenantKmsKeyProvider;
  tenantIdpToken?: TenantIdpTokenSource;
  /** Optional browser/dev proxy URL (e.g. '/kms') overriding the server-reported kmsEndpoint. */
  kmsEndpointOverride?: string;
}

function isKeyWrappingProvider(
  value: KeyWrappingProvider | ZeroTrustClientOptions,
): value is KeyWrappingProvider {
  return 'wrapVaultKey' in value && typeof value.wrapVaultKey === 'function';
}

export class ZeroTrustClient {
  private readonly keyProvider: KeyWrappingProvider;
  private readonly kmsKeyProvider: TenantKmsKeyProvider;
  private readonly tenantIdpToken?: TenantIdpTokenSource;
  private readonly kmsEndpointOverride?: string;

  constructor(
    public readonly baseUrl: string,
    public readonly session: AuthenticatedSession,
    keyProviderOrOptions:
      KeyWrappingProvider | ZeroTrustClientOptions = new ClientAsymmetricKeyProvider(),
  ) {
    if (isKeyWrappingProvider(keyProviderOrOptions)) {
      this.keyProvider = keyProviderOrOptions;
      this.kmsKeyProvider = new TenantKmsKeyProvider();
    } else {
      this.keyProvider = keyProviderOrOptions.keyProvider ?? new ClientAsymmetricKeyProvider();
      this.kmsKeyProvider = keyProviderOrOptions.kmsKeyProvider ?? new TenantKmsKeyProvider();
      this.tenantIdpToken = keyProviderOrOptions.tenantIdpToken;
      this.kmsEndpointOverride = keyProviderOrOptions.kmsEndpointOverride;
    }
  }

  static async onboardTenant(
    baseUrl: string,
    input: OnboardTenantInput,
    keyProvider: KeyWrappingProvider = new ClientAsymmetricKeyProvider(),
    kmsKeyProvider: TenantKmsKeyProvider = new TenantKmsKeyProvider(),
  ): Promise<OnboardTenantResult> {
    const [adminCreds, recordHolderCreds] = await Promise.all([
      prepareMemberCredentials(input.admin.password),
      prepareMemberCredentials(input.recordHolder.password),
    ]);

    const keyProviderKind = input.keyProviderKind ?? 'client-asymmetric';
    const vaultBundle = generateVaultBundle(1);

    if (keyProviderKind === 'tenant-kms') {
      if (!input.kms?.kmsEndpoint || !input.kms.kmsKeyUri || !input.kms.tenantIdpToken) {
        throw new Error(
          'tenant-kms onboarding requires kms.kmsEndpoint, kms.kmsKeyUri, and kms.tenantIdpToken',
        );
      }

      const tenantId = input.tenantId ?? globalThis.crypto.randomUUID();
      const kmsWrappedVaultBundle = await kmsKeyProvider.wrapVaultKey(vaultBundle, {
        kmsEndpoint: input.kms.kmsEndpoint,
        keyUri: input.kms.kmsKeyUri,
        tenantId,
        tenantIdpToken: input.kms.tenantIdpToken,
      });

      const response = await requestJson<{
        tenant: TenantSummary;
        roles: RoleSummary[];
        admin: MemberSummary;
        recordHolder: MemberSummary;
      }>(baseUrl, '/onboarding/tenant', {
        method: 'POST',
        body: JSON.stringify({
          tenantId,
          tenantName: input.tenantName,
          keyProviderKind: 'tenant-kms',
          kmsEndpoint: input.kms.kmsEndpoint,
          kmsKeyUri: input.kms.kmsKeyUri,
          kmsWrappedVaultBundle,
          admin: {
            email: input.admin.email,
            ...adminCreds,
          },
          recordHolder: {
            email: input.recordHolder.email,
            ...recordHolderCreds,
          },
        }),
      });

      return {
        ...response,
        recoveryShares: [],
        vaultBundle,
      };
    }

    const wrappedForRecordHolder = await keyProvider.wrapVaultKey(vaultBundle, {
      publicKeyBase64: recordHolderCreds.publicKeyBase64,
    });

    const recoveryKey = randomBytes(32);
    const wrappedForRecovery = await wrapVaultBundleWithRecoveryKey(vaultBundle, recoveryKey);
    const recoveryShares = splitSecret(recoveryKey, 3, 2);
    recoveryKey.fill(0);

    const response = await requestJson<{
      tenant: TenantSummary;
      roles: RoleSummary[];
      admin: MemberSummary;
      recordHolder: MemberSummary;
    }>(baseUrl, '/onboarding/tenant', {
      method: 'POST',
      body: JSON.stringify({
        ...(input.tenantId ? { tenantId: input.tenantId } : {}),
        tenantName: input.tenantName,
        keyProviderKind: 'client-asymmetric',
        admin: {
          email: input.admin.email,
          ...adminCreds,
        },
        recordHolder: {
          email: input.recordHolder.email,
          ...recordHolderCreds,
          wrappedVaultBundle: wrappedForRecordHolder,
        },
        recoveryWrappedVaultBundle: wrappedForRecovery,
      }),
    });

    return {
      ...response,
      recoveryShares,
      vaultBundle,
    };
  }

  static async login(
    baseUrl: string,
    email: string,
    password: string,
    keyProviderOrOptions:
      KeyWrappingProvider | ZeroTrustClientOptions = new ClientAsymmetricKeyProvider(),
  ): Promise<ZeroTrustClient> {
    const { kdfSaltBase64 } = await requestJson<{ kdfSaltBase64: string }>(baseUrl, '/auth/salt', {
      method: 'POST',
      body: JSON.stringify({ email }),
    });

    const { authKeyBase64, privateKeyKek } = await deriveSplitKeys(
      password,
      fromBase64(kdfSaltBase64),
    );

    const loginResp = await requestJson<{
      token: string;
      member: MemberSummary;
      encryptedPrivateKeyBase64: string;
      privateKeyIvBase64: string;
    }>(baseUrl, '/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, authKeyBase64 }),
    });

    const privateKey = await decryptPrivateKey(
      loginResp.encryptedPrivateKeyBase64,
      loginResp.privateKeyIvBase64,
      privateKeyKek,
    );

    return new ZeroTrustClient(
      baseUrl,
      {
        token: loginResp.token,
        member: loginResp.member,
        privateKey,
      },
      keyProviderOrOptions,
    );
  }

  private authHeaders(): Record<string, string> {
    return {
      authorization: `Bearer ${this.session.token}`,
    };
  }

  private async resolveTenantIdpToken(): Promise<string> {
    if (!this.tenantIdpToken) {
      throw new Error(
        'A Tenant IdP token is required to unwrap Vault Keys for a tenant-kms Tenant',
      );
    }
    return typeof this.tenantIdpToken === 'function'
      ? await this.tenantIdpToken()
      : this.tenantIdpToken;
  }

  async fetchAndUnwrapVaultBundle(): Promise<TenantVaultBundle> {
    const resp = await requestJson<{
      epoch: number;
      wrappedVaultBundle: string;
      keyProviderKind?: KeyProviderKind;
      kmsEndpoint?: string | null;
      kmsKeyUri?: string | null;
    }>(this.baseUrl, '/keys/vault', {
      method: 'GET',
      headers: this.authHeaders(),
    });

    if (resp.keyProviderKind === 'tenant-kms') {
      const kmsEndpoint = this.kmsEndpointOverride ?? resp.kmsEndpoint;
      if (!kmsEndpoint) {
        throw new Error('Server returned tenant-kms vault slot without kmsEndpoint');
      }
      const tenantIdpToken = await this.resolveTenantIdpToken();
      return this.kmsKeyProvider.unwrapVaultKey(resp.wrappedVaultBundle, {
        kmsEndpoint,
        tenantId: this.session.member.tenantId,
        tenantIdpToken,
      });
    }

    return this.keyProvider.unwrapVaultKey(resp.wrappedVaultBundle, {
      privateKey: this.session.privateKey,
    });
  }

  async grantVaultKey(targetMemberId: string): Promise<VaultKeyGrantResult> {
    const [vaultBundle, members] = await Promise.all([
      this.fetchAndUnwrapVaultBundle(),
      this.listMembers(),
    ]);

    const target = members.find((m) => m.id === targetMemberId);
    if (!target) {
      throw new ApiError(404, `Target Member ${targetMemberId} not found in Tenant`);
    }

    const wrappedVaultBundle = await this.keyProvider.wrapVaultKey(vaultBundle, {
      publicKeyBase64: target.publicKey,
    });

    return requestJson<VaultKeyGrantResult>(this.baseUrl, '/keys/grant', {
      method: 'POST',
      headers: this.authHeaders(),
      body: JSON.stringify({
        targetMemberId,
        epoch: vaultBundle.epoch,
        wrappedVaultBundle,
      }),
    });
  }

  async getVaultRotationContext(): Promise<VaultRotationContext> {
    return requestJson<VaultRotationContext>(this.baseUrl, '/keys/rotation-context', {
      method: 'GET',
      headers: this.authHeaders(),
    });
  }

  private async createRecoverySlot(
    bundle: TenantVaultBundle,
  ): Promise<{ recoveryWrappedVaultBundle: string; recoveryShares: RecoveryShare[] }> {
    const recoveryKey = randomBytes(32);
    try {
      const recoveryWrappedVaultBundle = await wrapVaultBundleWithRecoveryKey(bundle, recoveryKey);
      const recoveryShares = splitSecret(recoveryKey, 3, 2);
      return { recoveryWrappedVaultBundle, recoveryShares };
    } finally {
      recoveryKey.fill(0);
    }
  }

  private async rewrapRecordDeks(
    records: readonly { id: string; wrappedDek: string; vaultKeyEpoch: number }[],
    currentBundle: TenantVaultBundle,
    nextBundle: TenantVaultBundle,
  ): Promise<Array<{ healthRecordId: string; wrappedDek: string }>> {
    const tenantId = this.session.member.tenantId;
    return Promise.all(
      records.map(async (record) => {
        const dek = await unwrapRecordDek(
          record.wrappedDek,
          currentBundle.vaultKeyBase64,
          tenantId,
          record.id,
          record.vaultKeyEpoch,
        );
        try {
          const wrappedDek = await wrapRecordDek(
            dek,
            nextBundle.vaultKeyBase64,
            tenantId,
            record.id,
            nextBundle.epoch,
          );
          return {
            healthRecordId: record.id,
            wrappedDek,
          };
        } finally {
          dek.fill(0);
        }
      }),
    );
  }

  async rotateVaultKey(): Promise<VaultKeyRotationResult> {
    const [currentBundle, context] = await Promise.all([
      this.fetchAndUnwrapVaultBundle(),
      this.getVaultRotationContext(),
    ]);

    if (currentBundle.epoch !== context.currentEpoch) {
      throw new Error(
        `Local Vault Bundle epoch (${currentBundle.epoch}) does not match Tenant epoch (${context.currentEpoch})`,
      );
    }

    const nextBundle = rotateVaultBundle(currentBundle);
    const rewrappedRecords = await this.rewrapRecordDeks(
      context.recordsToRewrap,
      currentBundle,
      nextBundle,
    );

    let payload: Record<string, unknown>;
    let recoveryShares: RecoveryShare[];

    if (context.keyProviderKind === 'tenant-kms') {
      const kmsEndpoint = this.kmsEndpointOverride ?? context.kmsEndpoint;
      if (!kmsEndpoint || !context.kmsKeyUri) {
        throw new Error(
          'Server returned tenant-kms rotation context without kmsEndpoint or kmsKeyUri',
        );
      }

      const tenantIdpToken = await this.resolveTenantIdpToken();
      const kmsWrappedVaultBundle = await this.kmsKeyProvider.wrapVaultKey(nextBundle, {
        kmsEndpoint,
        keyUri: context.kmsKeyUri,
        tenantId: this.session.member.tenantId,
        tenantIdpToken,
      });

      payload = {
        newEpoch: nextBundle.epoch,
        kmsWrappedVaultBundle,
        rewrappedRecords,
      };
      recoveryShares = [];
    } else {
      const memberWrappedVaultBundles = await Promise.all(
        context.activeRecordHolders.map(async (recipient) => ({
          memberId: recipient.memberId,
          wrappedVaultBundle: await this.keyProvider.wrapVaultKey(nextBundle, {
            publicKeyBase64: recipient.publicKey,
          }),
        })),
      );

      const recoverySlot = await this.createRecoverySlot(nextBundle);
      payload = {
        newEpoch: nextBundle.epoch,
        memberWrappedVaultBundles,
        recoveryWrappedVaultBundle: recoverySlot.recoveryWrappedVaultBundle,
        rewrappedRecords,
      };
      recoveryShares = recoverySlot.recoveryShares;
    }

    const result = await requestJson<{
      epoch: number;
      rotationRequired: boolean;
      rewrappedRecordCount: number;
      recipientCount: number;
    }>(this.baseUrl, '/keys/rotate', {
      method: 'POST',
      headers: this.authHeaders(),
      body: JSON.stringify(payload),
    });

    return {
      ...result,
      recoveryShares,
    };
  }

  async getRecoverySlot(): Promise<RecoverySlotContext> {
    return requestJson<RecoverySlotContext>(this.baseUrl, '/keys/recovery-slot', {
      method: 'GET',
      headers: this.authHeaders(),
    });
  }

  async recoverVaultKey(input: RecoverVaultKeyInput): Promise<VaultKeyRecoveryResult> {
    const reconstructedKey = combineShares(input.recoveryShares);
    let currentBundle: TenantVaultBundle;
    let slot: RecoverySlotContext;
    try {
      slot = await this.getRecoverySlot();
      currentBundle = await unwrapVaultBundleWithRecoveryKey(
        slot.recoveryWrappedVaultBundle,
        reconstructedKey,
        slot.currentEpoch,
      );
    } finally {
      reconstructedKey.fill(0);
    }

    if (currentBundle.epoch !== slot.currentEpoch) {
      throw new Error(
        `Recovery Vault Bundle epoch (${currentBundle.epoch}) does not match Tenant epoch (${slot.currentEpoch})`,
      );
    }

    const target = slot.activeRecordHolders.find((h) => h.memberId === input.targetMemberId);
    if (!target) {
      throw new ApiError(
        404,
        `Target active RecordHolder ${input.targetMemberId} not found in Tenant`,
      );
    }

    const nextBundle = rotateVaultBundle(currentBundle);

    const targetWrappedVaultBundle = await this.keyProvider.wrapVaultKey(nextBundle, {
      publicKeyBase64: target.publicKey,
    });

    const { recoveryWrappedVaultBundle, recoveryShares } =
      await this.createRecoverySlot(nextBundle);
    const rewrappedRecords = await this.rewrapRecordDeks(
      slot.recordsToRewrap,
      currentBundle,
      nextBundle,
    );

    const result = await requestJson<{
      epoch: number;
      targetMemberId: string;
      rotationRequired: boolean;
      rewrappedRecordCount: number;
    }>(this.baseUrl, '/keys/recover', {
      method: 'POST',
      headers: this.authHeaders(),
      body: JSON.stringify({
        newEpoch: nextBundle.epoch,
        targetMemberId: input.targetMemberId,
        targetWrappedVaultBundle,
        recoveryWrappedVaultBundle,
        rewrappedRecords,
      }),
    });

    return {
      ...result,
      recoveryShares,
    };
  }

  async listRoles(): Promise<RoleSummary[]> {
    const resp = await requestJson<{ roles: RoleSummary[] }>(this.baseUrl, '/roles', {
      method: 'GET',
      headers: this.authHeaders(),
    });
    return resp.roles;
  }

  async renameRole(roleId: string, displayName: string): Promise<RoleSummary> {
    return requestJson<RoleSummary>(this.baseUrl, `/roles/${encodeURIComponent(roleId)}`, {
      method: 'PATCH',
      headers: this.authHeaders(),
      body: JSON.stringify({ displayName }),
    });
  }

  async listMembers(): Promise<MemberSummary[]> {
    const resp = await requestJson<{ members: MemberSummary[] }>(this.baseUrl, '/members', {
      method: 'GET',
      headers: this.authHeaders(),
    });
    return resp.members;
  }

  async createMember(input: CreateMemberInput): Promise<MemberSummary> {
    const creds = await prepareMemberCredentials(input.password);
    return requestJson<MemberSummary>(this.baseUrl, '/members', {
      method: 'POST',
      headers: this.authHeaders(),
      body: JSON.stringify({
        email: input.email,
        roleCapability: input.roleCapability,
        ...creds,
      }),
    });
  }

  async assignMemberRole(memberId: string, roleCapability: RoleCapability): Promise<MemberSummary> {
    return requestJson<MemberSummary>(
      this.baseUrl,
      `/members/${encodeURIComponent(memberId)}/role`,
      {
        method: 'PATCH',
        headers: this.authHeaders(),
        body: JSON.stringify({ roleCapability }),
      },
    );
  }

  async deactivateMember(memberId: string): Promise<MemberSummary> {
    return requestJson<MemberSummary>(
      this.baseUrl,
      `/members/${encodeURIComponent(memberId)}/deactivate`,
      {
        method: 'POST',
        headers: this.authHeaders(),
      },
    );
  }

  async createEmployee(input: CreateEmployeeInput): Promise<EmployeeSummary> {
    return requestJson<EmployeeSummary>(this.baseUrl, '/employees', {
      method: 'POST',
      headers: this.authHeaders(),
      body: JSON.stringify(input),
    });
  }

  async listEmployees(): Promise<EmployeeSummary[]> {
    const resp = await requestJson<{ employees: EmployeeSummary[] }>(this.baseUrl, '/employees', {
      method: 'GET',
      headers: this.authHeaders(),
    });
    return resp.employees;
  }

  private async fetchEncryptedHealthRecord(healthRecordId: string): Promise<EncryptedHealthRecord> {
    return requestJson<EncryptedHealthRecord>(
      this.baseUrl,
      `/health-records/${encodeURIComponent(healthRecordId)}`,
      {
        method: 'GET',
        headers: this.authHeaders(),
      },
    );
  }

  private async withRecordDek<T>(
    record: EncryptedHealthRecord,
    vaultBundle: TenantVaultBundle,
    fn: (dek: Uint8Array) => Promise<T>,
  ): Promise<T> {
    if (!record.wrappedDek || record.shreddedAt) {
      throw new Error(`HealthRecord ${record.id} has been crypto-shredded`);
    }
    const dek = await unwrapRecordDek(
      record.wrappedDek,
      vaultBundle.vaultKeyBase64,
      record.tenantId,
      record.id,
      record.vaultKeyEpoch,
    );
    try {
      return await fn(dek);
    } finally {
      dek.fill(0);
    }
  }

  private async decryptRecord(
    record: EncryptedHealthRecord,
    vaultBundle: TenantVaultBundle,
  ): Promise<DecryptedHealthRecord> {
    return this.withRecordDek(record, vaultBundle, async (dek) => {
      const versions = await Promise.all(
        record.versions.map(async (v) => ({
          id: v.id,
          versionNumber: v.versionNumber,
          payload: await decryptHealthRecordVersion(
            v.ciphertext,
            v.iv,
            dek,
            record.tenantId,
            record.id,
            v.versionNumber,
          ),
          createdByMemberId: v.createdByMemberId,
          createdAt: v.createdAt,
        })),
      );
      return {
        id: record.id,
        tenantId: record.tenantId,
        employeeBlindIndex: record.employeeBlindIndex,
        vaultKeyEpoch: record.vaultKeyEpoch,
        shreddedAt: record.shreddedAt,
        createdAt: record.createdAt,
        versions,
      };
    });
  }

  async createHealthRecord(input: CreateHealthRecordInput): Promise<DecryptedHealthRecord> {
    const vaultBundle = await this.fetchAndUnwrapVaultBundle();
    const healthRecordId = globalThis.crypto.randomUUID();
    const tenantId = this.session.member.tenantId;
    const employeeBlindIndex = await computeEmployeeBlindIndex(
      vaultBundle.blindIndexKeyBase64,
      input.employeeId,
    );

    const dek = generateRecordDek();
    try {
      const wrappedDek = await wrapRecordDek(
        dek,
        vaultBundle.vaultKeyBase64,
        tenantId,
        healthRecordId,
        vaultBundle.epoch,
      );
      const { ciphertextBase64, ivBase64 } = await encryptHealthRecordVersion(
        input.payload,
        dek,
        tenantId,
        healthRecordId,
        1,
      );

      const created = await requestJson<EncryptedHealthRecord>(this.baseUrl, '/health-records', {
        method: 'POST',
        headers: this.authHeaders(),
        body: JSON.stringify({
          id: healthRecordId,
          employeeBlindIndex,
          wrappedDek,
          vaultKeyEpoch: vaultBundle.epoch,
          ciphertext: ciphertextBase64,
          iv: ivBase64,
        }),
      });

      return this.decryptRecord(created, vaultBundle);
    } finally {
      dek.fill(0);
    }
  }

  async searchHealthRecordsByEmployee(employeeId: string): Promise<DecryptedHealthRecord[]> {
    const vaultBundle = await this.fetchAndUnwrapVaultBundle();
    const blindIndex = await computeEmployeeBlindIndex(vaultBundle.blindIndexKeyBase64, employeeId);
    const resp = await requestJson<{ records: EncryptedHealthRecord[] }>(
      this.baseUrl,
      `/health-records?blindIndex=${encodeURIComponent(blindIndex)}`,
      {
        method: 'GET',
        headers: this.authHeaders(),
      },
    );
    const activeRecords = resp.records.filter(
      (r) => r.shreddedAt === null && r.wrappedDek !== null,
    );
    return Promise.all(activeRecords.map((r) => this.decryptRecord(r, vaultBundle)));
  }

  async getHealthRecord(healthRecordId: string): Promise<DecryptedHealthRecord> {
    const vaultBundle = await this.fetchAndUnwrapVaultBundle();
    const record = await this.fetchEncryptedHealthRecord(healthRecordId);
    return this.decryptRecord(record, vaultBundle);
  }

  async shredHealthRecord(healthRecordId: string): Promise<ShredHealthRecordResult> {
    return requestJson<ShredHealthRecordResult>(
      this.baseUrl,
      `/health-records/${encodeURIComponent(healthRecordId)}/shred`,
      {
        method: 'POST',
        headers: this.authHeaders(),
      },
    );
  }

  async shredTenant(): Promise<ShredTenantResult> {
    return requestJson<ShredTenantResult>(this.baseUrl, '/tenant/shred', {
      method: 'POST',
      headers: this.authHeaders(),
    });
  }

  async appendHealthRecordVersion(
    healthRecordId: string,
    payload: HealthRecordPayload,
  ): Promise<DecryptedHealthRecord> {
    const vaultBundle = await this.fetchAndUnwrapVaultBundle();
    const existing = await this.fetchEncryptedHealthRecord(healthRecordId);
    const nextVersionNumber =
      existing.versions.reduce((max, v) => Math.max(max, v.versionNumber), 0) + 1;

    const updated = await this.withRecordDek(existing, vaultBundle, async (dek) => {
      const { ciphertextBase64, ivBase64 } = await encryptHealthRecordVersion(
        payload,
        dek,
        existing.tenantId,
        existing.id,
        nextVersionNumber,
      );

      return requestJson<EncryptedHealthRecord>(
        this.baseUrl,
        `/health-records/${encodeURIComponent(healthRecordId)}/versions`,
        {
          method: 'POST',
          headers: this.authHeaders(),
          body: JSON.stringify({
            versionNumber: nextVersionNumber,
            ciphertext: ciphertextBase64,
            iv: ivBase64,
          }),
        },
      );
    });

    return this.decryptRecord(updated, vaultBundle);
  }

  async listAuditEntries(): Promise<AuditEntriesResponse> {
    return requestJson<AuditEntriesResponse>(this.baseUrl, '/audit', {
      method: 'GET',
      headers: this.authHeaders(),
    });
  }

  async verifyAuditChain(): Promise<AuditVerificationResult> {
    return requestJson<AuditVerificationResult>(this.baseUrl, '/audit/verify', {
      method: 'GET',
      headers: this.authHeaders(),
    });
  }

  async simulateAuditTamper(input: TamperAuditInput): Promise<TamperAuditResult> {
    return requestJson<TamperAuditResult>(this.baseUrl, '/demo/tamper-audit', {
      method: 'POST',
      headers: this.authHeaders(),
      body: JSON.stringify(input),
    });
  }

  async getVendorDbView(): Promise<VendorDbView> {
    return requestJson<VendorDbView>(this.baseUrl, '/demo/vendor-db-view', {
      method: 'GET',
      headers: this.authHeaders(),
    });
  }
}
