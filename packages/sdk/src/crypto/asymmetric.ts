import { fromBase64, randomBytes, toBase64, toBufferSource } from './encoding.js';

export interface MemberKeypair {
  publicKeyBase64: string;
  privateKey: CryptoKey;
  privateKeyPkcs8: Uint8Array;
}

export interface EncryptedPrivateKey {
  encryptedPrivateKeyBase64: string;
  ivBase64: string;
}

export async function generateMemberKeypair(): Promise<MemberKeypair> {
  const subtle = globalThis.crypto.subtle;
  const pair = await subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  );

  const spki = await subtle.exportKey('spki', pair.publicKey);
  const pkcs8 = await subtle.exportKey('pkcs8', pair.privateKey);

  return {
    publicKeyBase64: toBase64(new Uint8Array(spki)),
    privateKey: pair.privateKey,
    privateKeyPkcs8: new Uint8Array(pkcs8),
  };
}

export async function importPublicKey(publicKeyBase64: string): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    'spki',
    toBufferSource(fromBase64(publicKeyBase64)),
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt'],
  );
}

export async function encryptPrivateKey(
  privateKeyPkcs8: Uint8Array,
  privateKeyKek: CryptoKey,
): Promise<EncryptedPrivateKey> {
  const iv = randomBytes(12);
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toBufferSource(iv) },
    privateKeyKek,
    toBufferSource(privateKeyPkcs8),
  );
  return {
    encryptedPrivateKeyBase64: toBase64(new Uint8Array(ciphertext)),
    ivBase64: toBase64(iv),
  };
}

export async function decryptPrivateKey(
  encryptedPrivateKeyBase64: string,
  ivBase64: string,
  privateKeyKek: CryptoKey,
): Promise<CryptoKey> {
  const subtle = globalThis.crypto.subtle;
  const pkcs8 = await subtle.decrypt(
    { name: 'AES-GCM', iv: toBufferSource(fromBase64(ivBase64)) },
    privateKeyKek,
    toBufferSource(fromBase64(encryptedPrivateKeyBase64)),
  );
  return subtle.importKey(
    'pkcs8',
    pkcs8,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt'],
  );
}
