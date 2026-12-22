import type { TenantVaultBundle } from '../types.js';
import { importPublicKey } from './asymmetric.js';
import { fromBase64, randomBytes, toBase64, toBufferSource } from './encoding.js';
import { aesGcmDecryptJson, aesGcmEncryptJson } from './symmetric.js';

export interface AsymmetricWrapTarget {
  publicKeyBase64: string;
}

export interface AsymmetricUnwrapCredentials {
  privateKey: CryptoKey;
}

/**
 * Seam for wrapping and unwrapping Tenant Vault Bundles (ADR-0001).
 * Default implementation uses client-side asymmetric encryption; a future
 * TenantKmsKeyProvider (HYOK) can supply its own target/credentials types
 * without changing record encryption or server storage contracts.
 */
export interface KeyWrappingProvider<
  TWrapTarget = AsymmetricWrapTarget,
  TUnwrapCredentials = AsymmetricUnwrapCredentials,
> {
  readonly kind: string;
  wrapVaultKey(bundle: TenantVaultBundle, target: TWrapTarget): Promise<string>;
  unwrapVaultKey(
    wrappedBundle: string,
    credentials: TUnwrapCredentials,
  ): Promise<TenantVaultBundle>;
}

interface HybridWrappedPayload {
  v: 1;
  alg: 'RSA-OAEP-256+AES-256-GCM';
  encryptedKey: string;
  iv: string;
  ciphertext: string;
}

export class ClientAsymmetricKeyProvider implements KeyWrappingProvider<
  AsymmetricWrapTarget,
  AsymmetricUnwrapCredentials
> {
  readonly kind = 'client-asymmetric';

  async wrapVaultKey(bundle: TenantVaultBundle, target: AsymmetricWrapTarget): Promise<string> {
    const ephemeralKey = randomBytes(32);
    const { ciphertextBase64, ivBase64 } = await aesGcmEncryptJson(bundle, ephemeralKey);
    const publicKey = await importPublicKey(target.publicKeyBase64);
    const encryptedKeyBuf = await globalThis.crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      publicKey,
      toBufferSource(ephemeralKey),
    );

    const envelope: HybridWrappedPayload = {
      v: 1,
      alg: 'RSA-OAEP-256+AES-256-GCM',
      encryptedKey: toBase64(new Uint8Array(encryptedKeyBuf)),
      iv: ivBase64,
      ciphertext: ciphertextBase64,
    };
    return JSON.stringify(envelope);
  }

  async unwrapVaultKey(
    wrappedBundle: string,
    credentials: AsymmetricUnwrapCredentials,
  ): Promise<TenantVaultBundle> {
    const envelope = JSON.parse(wrappedBundle) as HybridWrappedPayload;
    if (envelope.v !== 1 || envelope.alg !== 'RSA-OAEP-256+AES-256-GCM') {
      throw new Error(`Unsupported wrapped vault bundle format: ${envelope.alg}`);
    }

    const ephemeralKeyBuf = await globalThis.crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      credentials.privateKey,
      toBufferSource(fromBase64(envelope.encryptedKey)),
    );

    return aesGcmDecryptJson<TenantVaultBundle>(
      envelope.ciphertext,
      envelope.iv,
      new Uint8Array(ephemeralKeyBuf),
    );
  }
}
