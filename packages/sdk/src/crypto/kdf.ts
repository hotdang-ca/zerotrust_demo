import { toBase64, toBufferSource, utf8ToBytes } from './encoding.js';

const PBKDF2_ITERATIONS = 100_000;

export interface SplitPasswordKeys {
  /** Sent to the server for authentication; server never sees the raw password. */
  authKeyBase64: string;
  /** Stays strictly on the client to decrypt the Member's private key. */
  privateKeyKek: CryptoKey;
}

export async function deriveSplitKeys(
  password: string,
  salt: Uint8Array,
): Promise<SplitPasswordKeys> {
  const subtle = globalThis.crypto.subtle;

  const basePasswordKey = await subtle.importKey(
    'raw',
    toBufferSource(utf8ToBytes(password)),
    'PBKDF2',
    false,
    ['deriveBits'],
  );

  const masterBits = await subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: toBufferSource(salt),
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    basePasswordKey,
    256,
  );

  const hkdfKey = await subtle.importKey('raw', masterBits, 'HKDF', false, [
    'deriveBits',
    'deriveKey',
  ]);

  const authBits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toBufferSource(salt),
      info: toBufferSource(utf8ToBytes('zerotrust-auth-key-v1')),
    },
    hkdfKey,
    256,
  );

  const privateKeyKek = await subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toBufferSource(salt),
      info: toBufferSource(utf8ToBytes('zerotrust-private-key-kek-v1')),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );

  return {
    authKeyBase64: toBase64(new Uint8Array(authBits)),
    privateKeyKek,
  };
}
