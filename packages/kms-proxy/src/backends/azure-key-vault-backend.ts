import {
  ClientSecretCredential,
  DefaultAzureCredential,
  type TokenCredential,
} from '@azure/identity';
import { CryptographyClient, KeyClient, parseKeyVaultKeyIdentifier } from '@azure/keyvault-keys';
import { KmsKeyDisabledError, type KmsBackend, type KmsKeyStatus } from '../types.js';

export interface ParsedAzureKeyUri {
  vaultUrl: string;
  keyName: string;
  keyVersion?: string;
}

export interface AzureKeyClientLike {
  getKey(
    name: string,
    options?: { version?: string },
  ): Promise<{ properties: { enabled?: boolean; version?: string } }>;
  updateKeyProperties(
    name: string,
    keyVersion: string,
    options: { enabled: boolean },
  ): Promise<{ properties: { enabled?: boolean; version?: string } }>;
}

export interface AzureCryptographyClientLike {
  wrapKey(algorithm: 'RSA-OAEP-256', key: Uint8Array): Promise<{ result: Uint8Array }>;
  unwrapKey(algorithm: 'RSA-OAEP-256', encryptedKey: Uint8Array): Promise<{ result: Uint8Array }>;
}

export interface AzureKeyVaultClientFactory {
  getKeyClient(vaultUrl: string): AzureKeyClientLike;
  getCryptographyClient(keyUri: string): AzureCryptographyClientLike;
}

export interface AzureKeyVaultBackendOptions {
  credential?: TokenCredential;
  tenantId?: string;
  clientId?: string;
  clientSecret?: string;
  clientFactory?: AzureKeyVaultClientFactory;
}

export function parseAzureKeyUri(keyUri: string): ParsedAzureKeyUri {
  let url: URL;
  try {
    url = new URL(keyUri);
  } catch {
    throw new Error(`Invalid Azure Key Vault key URI: ${keyUri}`);
  }

  if (url.protocol !== 'https:') {
    throw new Error(`Azure Key Vault key URI must use HTTPS: ${keyUri}`);
  }

  const segments = url.pathname.split('/').filter(Boolean);
  if (segments[0] !== 'keys' || segments.length < 2 || segments.length > 3) {
    throw new Error(`Azure Key Vault key URI must reference /keys/<name>[/<version>]: ${keyUri}`);
  }

  const parsed = parseKeyVaultKeyIdentifier(keyUri);
  if (!parsed.vaultUrl || !parsed.name) {
    throw new Error(`Invalid Azure Key Vault key URI: ${keyUri}`);
  }

  return {
    vaultUrl: parsed.vaultUrl,
    keyName: parsed.name,
    keyVersion: parsed.version || undefined,
  };
}

function isAzureKeyDisabledError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) {
    return false;
  }
  const candidate = err as {
    statusCode?: number;
    code?: string;
    message?: string;
    details?: { error?: { code?: string; message?: string; innerError?: { code?: string } } };
  };
  const message = typeof candidate.message === 'string' ? candidate.message.toLowerCase() : '';
  const code = typeof candidate.code === 'string' ? candidate.code.toLowerCase() : '';
  const innerCode = candidate.details?.error?.innerError?.code?.toLowerCase() ?? '';
  const detailMessage = candidate.details?.error?.message?.toLowerCase() ?? '';

  return (
    code === 'keydisabled' ||
    innerCode === 'keydisabled' ||
    message.includes('disabled') ||
    detailMessage.includes('disabled')
  );
}

function createCredential(options?: AzureKeyVaultBackendOptions): TokenCredential {
  if (options?.credential) {
    return options.credential;
  }
  if (options?.tenantId && options?.clientId && options?.clientSecret) {
    return new ClientSecretCredential(options.tenantId, options.clientId, options.clientSecret);
  }
  return new DefaultAzureCredential();
}

function createDefaultClientFactory(credential: TokenCredential): AzureKeyVaultClientFactory {
  const keyClients = new Map<string, KeyClient>();
  return {
    getKeyClient(vaultUrl: string): AzureKeyClientLike {
      let client = keyClients.get(vaultUrl);
      if (!client) {
        client = new KeyClient(vaultUrl, credential);
        keyClients.set(vaultUrl, client);
      }
      return client;
    },
    getCryptographyClient(keyUri: string): AzureCryptographyClientLike {
      return new CryptographyClient(keyUri, credential);
    },
  };
}

export class AzureKeyVaultBackend implements KmsBackend {
  readonly kind = 'azure-key-vault' as const;
  readonly wrapAlgorithm = 'AZURE-KV-RSA-OAEP-256+AES-256-GCM' as const;

  private readonly clientFactory: AzureKeyVaultClientFactory;

  constructor(options?: AzureKeyVaultBackendOptions) {
    if (options?.clientFactory) {
      this.clientFactory = options.clientFactory;
    } else {
      const credential = createCredential(options);
      this.clientFactory = createDefaultClientFactory(credential);
    }
  }

  private async runCryptoOp<T>(keyUri: string, op: () => Promise<T>): Promise<T> {
    try {
      return await op();
    } catch (err) {
      if (isAzureKeyDisabledError(err)) {
        throw new KmsKeyDisabledError(
          keyUri,
          err instanceof Error ? err.message : `TenantMasterKey is disabled: ${keyUri}`,
        );
      }
      throw err;
    }
  }

  async wrapKey(keyUri: string, plaintextKey: Uint8Array): Promise<Uint8Array> {
    const status = await this.getKeyStatus(keyUri);
    if (!status.enabled) {
      throw new KmsKeyDisabledError(keyUri);
    }

    const cryptoClient = this.clientFactory.getCryptographyClient(keyUri);
    const wrapped = await this.runCryptoOp(keyUri, () =>
      cryptoClient.wrapKey('RSA-OAEP-256', plaintextKey),
    );
    return new Uint8Array(wrapped.result);
  }

  async unwrapKey(keyUri: string, wrappedKey: Uint8Array): Promise<Uint8Array> {
    parseAzureKeyUri(keyUri);

    const cryptoClient = this.clientFactory.getCryptographyClient(keyUri);
    const unwrapped = await this.runCryptoOp(keyUri, () =>
      cryptoClient.unwrapKey('RSA-OAEP-256', wrappedKey),
    );
    return new Uint8Array(unwrapped.result);
  }

  async getKeyStatus(keyUri: string): Promise<KmsKeyStatus> {
    const { vaultUrl, keyName, keyVersion } = parseAzureKeyUri(keyUri);
    const keyClient = this.clientFactory.getKeyClient(vaultUrl);
    const key = await keyClient.getKey(keyName, keyVersion ? { version: keyVersion } : undefined);
    return {
      keyUri,
      enabled: key.properties.enabled ?? false,
      backendKind: this.kind,
      algorithm: this.wrapAlgorithm,
    };
  }

  async setKeyEnabled(keyUri: string, enabled: boolean): Promise<KmsKeyStatus> {
    const { vaultUrl, keyName, keyVersion } = parseAzureKeyUri(keyUri);
    const keyClient = this.clientFactory.getKeyClient(vaultUrl);

    let resolvedVersion = keyVersion;
    if (!resolvedVersion) {
      const existing = await keyClient.getKey(keyName);
      resolvedVersion = existing.properties.version;
    }
    if (!resolvedVersion) {
      throw new Error(`Unable to resolve Azure Key Vault key version for ${keyUri}`);
    }

    const updated = await keyClient.updateKeyProperties(keyName, resolvedVersion, { enabled });
    return {
      keyUri,
      enabled: updated.properties.enabled ?? enabled,
      backendKind: this.kind,
      algorithm: this.wrapAlgorithm,
    };
  }
}
