import type { TenantVaultBundle } from '../types.js';
import type { KeyWrappingProvider } from './key-provider.js';

export interface KmsUnwrapCredentials {
  kmsEndpoint: string;
  tenantId: string;
  tenantIdpToken: string;
}

export interface KmsWrapTarget extends KmsUnwrapCredentials {
  keyUri: string;
}

export class KmsKeyAccessError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = 'KmsKeyAccessError';
    this.status = status;
    this.code = code;
  }
}

export class TenantKmsKeyProvider implements KeyWrappingProvider<
  KmsWrapTarget,
  KmsUnwrapCredentials
> {
  readonly kind = 'tenant-kms' as const;
  private readonly fetchFn: typeof fetch;

  constructor(options?: { fetchFn?: typeof fetch }) {
    this.fetchFn = options?.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
  }

  private async postJson<T extends { error?: string; code?: string }>(
    kmsEndpoint: string,
    path: string,
    tenantIdpToken: string,
    body: unknown,
    fallbackError: string,
  ): Promise<T> {
    const endpoint = kmsEndpoint.replace(/\/$/, '');
    const res = await this.fetchFn(`${endpoint}${path}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${tenantIdpToken}`,
      },
      body: JSON.stringify(body),
    });

    const data = (await res.json().catch(() => ({}))) as T;
    if (!res.ok) {
      throw new KmsKeyAccessError(
        res.status,
        data.error ?? `${fallbackError} (${res.status})`,
        data.code,
      );
    }
    return data;
  }

  async wrapVaultKey(bundle: TenantVaultBundle, target: KmsWrapTarget): Promise<string> {
    const data = await this.postJson<{
      wrappedVaultBundle?: string;
      error?: string;
      code?: string;
    }>(
      target.kmsEndpoint,
      '/v1/wrap',
      target.tenantIdpToken,
      {
        tenantId: target.tenantId,
        keyUri: target.keyUri,
        bundle,
      },
      'KeyAccessService wrap failed',
    );

    if (!data.wrappedVaultBundle) {
      throw new KmsKeyAccessError(502, 'KeyAccessService wrap response missing wrappedVaultBundle');
    }
    return data.wrappedVaultBundle;
  }

  async unwrapVaultKey(
    wrappedBundle: string,
    credentials: KmsUnwrapCredentials,
  ): Promise<TenantVaultBundle> {
    const data = await this.postJson<{ bundle?: TenantVaultBundle; error?: string; code?: string }>(
      credentials.kmsEndpoint,
      '/v1/unwrap',
      credentials.tenantIdpToken,
      {
        tenantId: credentials.tenantId,
        wrappedVaultBundle: wrappedBundle,
      },
      'KeyAccessService unwrap failed',
    );

    if (!data.bundle) {
      throw new KmsKeyAccessError(502, 'KeyAccessService unwrap response missing bundle');
    }
    return data.bundle;
  }
}
