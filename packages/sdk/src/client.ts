import {
  decryptPrivateKey,
  encryptPrivateKey,
  generateMemberKeypair,
} from './crypto/asymmetric.js';
import { fromBase64, randomBytes, toBase64 } from './crypto/encoding.js';
import { deriveSplitKeys } from './crypto/kdf.js';
import {
  ClientAsymmetricKeyProvider,
  type KeyWrappingProvider,
} from './crypto/key-provider.js';
import { splitSecret } from './crypto/shamir.js';
import { generateVaultBundle, wrapVaultBundleWithRecoveryKey } from './crypto/vault.js';
import type {
  AuthenticatedSession,
  MemberSummary,
  OnboardTenantInput,
  OnboardTenantResult,
  PreparedMemberCredentials,
  RoleSummary,
  TenantSummary,
  TenantVaultBundle,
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

async function requestJson<T>(
  baseUrl: string,
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const response = await fetch(`${baseUrl}${path}`, {
    ...init,
    headers: {
      'content-type': 'application/json',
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

export class ZeroTrustClient {
  private readonly keyProvider: KeyWrappingProvider;

  constructor(
    public readonly baseUrl: string,
    public readonly session: AuthenticatedSession,
    keyProvider: KeyWrappingProvider = new ClientAsymmetricKeyProvider(),
  ) {
    this.keyProvider = keyProvider;
  }

  static async onboardTenant(
    baseUrl: string,
    input: OnboardTenantInput,
    keyProvider: KeyWrappingProvider = new ClientAsymmetricKeyProvider(),
  ): Promise<OnboardTenantResult> {
    const [adminCreds, recordHolderCreds] = await Promise.all([
      prepareMemberCredentials(input.admin.password),
      prepareMemberCredentials(input.recordHolder.password),
    ]);

    const vaultBundle = generateVaultBundle(1);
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
        tenantName: input.tenantName,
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
    keyProvider: KeyWrappingProvider = new ClientAsymmetricKeyProvider(),
  ): Promise<ZeroTrustClient> {
    const { kdfSaltBase64 } = await requestJson<{ kdfSaltBase64: string }>(
      baseUrl,
      '/auth/salt',
      {
        method: 'POST',
        body: JSON.stringify({ email }),
      },
    );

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
      keyProvider,
    );
  }

  async fetchAndUnwrapVaultBundle(): Promise<TenantVaultBundle> {
    const resp = await requestJson<{
      epoch: number;
      wrappedVaultBundle: string;
    }>(this.baseUrl, '/keys/vault', {
      method: 'GET',
      headers: {
        authorization: `Bearer ${this.session.token}`,
      },
    });

    return this.keyProvider.unwrapVaultKey(resp.wrappedVaultBundle, {
      privateKey: this.session.privateKey,
    });
  }
}
