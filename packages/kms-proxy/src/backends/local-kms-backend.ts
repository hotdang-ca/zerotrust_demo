import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { KmsKeyDisabledError, type KmsBackend, type KmsKeyStatus } from '../types.js';

interface LocalMasterKeyEntry {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  enabled: boolean;
}

interface PersistedLocalMasterKey {
  publicJwk: JsonWebKey;
  privateJwk: JsonWebKey;
  enabled: boolean;
}

interface PersistedLocalKmsState {
  keys: Record<string, PersistedLocalMasterKey>;
}

export interface LocalKmsBackendOptions {
  /** Optional path to persist local RSA master keys and kill-switch state across restarts. */
  stateFilePath?: string;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export class LocalKmsBackend implements KmsBackend {
  readonly kind = 'local' as const;
  readonly wrapAlgorithm = 'LOCAL-KMS-RSA-OAEP-256+AES-256-GCM' as const;

  private readonly keys = new Map<string, LocalMasterKeyEntry>();
  private readonly stateFilePath?: string;
  private loadedFromDisk = false;

  constructor(options?: LocalKmsBackendOptions) {
    this.stateFilePath = options?.stateFilePath;
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loadedFromDisk) {
      return;
    }
    this.loadedFromDisk = true;
    if (!this.stateFilePath || !existsSync(this.stateFilePath)) {
      return;
    }

    const raw = JSON.parse(readFileSync(this.stateFilePath, 'utf8')) as PersistedLocalKmsState;
    for (const [keyUri, saved] of Object.entries(raw.keys ?? {})) {
      const publicKey = await globalThis.crypto.subtle.importKey(
        'jwk',
        saved.publicJwk,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        true,
        ['encrypt'],
      );
      const privateKey = await globalThis.crypto.subtle.importKey(
        'jwk',
        saved.privateJwk,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        true,
        ['decrypt'],
      );
      this.keys.set(keyUri, { publicKey, privateKey, enabled: saved.enabled });
    }
  }

  private async persist(): Promise<void> {
    if (!this.stateFilePath) {
      return;
    }
    const serialized: PersistedLocalKmsState = { keys: {} };
    for (const [keyUri, entry] of this.keys.entries()) {
      serialized.keys[keyUri] = {
        publicJwk: await globalThis.crypto.subtle.exportKey('jwk', entry.publicKey),
        privateJwk: await globalThis.crypto.subtle.exportKey('jwk', entry.privateKey),
        enabled: entry.enabled,
      };
    }
    mkdirSync(dirname(this.stateFilePath), { recursive: true });
    writeFileSync(this.stateFilePath, JSON.stringify(serialized, null, 2), 'utf8');
  }

  private async getOrCreateKey(keyUri: string): Promise<LocalMasterKeyEntry> {
    await this.ensureLoaded();
    const existing = this.keys.get(keyUri);
    if (existing) {
      return existing;
    }

    const extractable = this.stateFilePath !== undefined;
    const pair = await globalThis.crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      extractable,
      ['encrypt', 'decrypt'],
    );

    const entry: LocalMasterKeyEntry = {
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
      enabled: true,
    };
    this.keys.set(keyUri, entry);
    await this.persist();
    return entry;
  }

  async wrapKey(keyUri: string, plaintextKey: Uint8Array): Promise<Uint8Array> {
    const entry = await this.getOrCreateKey(keyUri);
    if (!entry.enabled) {
      throw new KmsKeyDisabledError(keyUri);
    }

    const encrypted = await globalThis.crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      entry.publicKey,
      toArrayBuffer(plaintextKey),
    );
    return new Uint8Array(encrypted);
  }

  async unwrapKey(keyUri: string, wrappedKey: Uint8Array): Promise<Uint8Array> {
    const entry = await this.getOrCreateKey(keyUri);
    if (!entry.enabled) {
      throw new KmsKeyDisabledError(keyUri);
    }

    const decrypted = await globalThis.crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      entry.privateKey,
      toArrayBuffer(wrappedKey),
    );
    return new Uint8Array(decrypted);
  }

  async getKeyStatus(keyUri: string): Promise<KmsKeyStatus> {
    const entry = await this.getOrCreateKey(keyUri);
    return {
      keyUri,
      enabled: entry.enabled,
      backendKind: this.kind,
      algorithm: this.wrapAlgorithm,
    };
  }

  async setKeyEnabled(keyUri: string, enabled: boolean): Promise<KmsKeyStatus> {
    const entry = await this.getOrCreateKey(keyUri);
    entry.enabled = enabled;
    await this.persist();
    return {
      keyUri,
      enabled: entry.enabled,
      backendKind: this.kind,
      algorithm: this.wrapAlgorithm,
    };
  }
}
