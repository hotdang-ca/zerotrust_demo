import {
  bytesToUtf8,
  fromBase64,
  randomBytes,
  toBase64,
  toBufferSource,
  utf8ToBytes,
} from './encoding.js';

export async function aesGcmEncryptJson(
  payload: unknown,
  keyBytes: Uint8Array,
  aad?: string,
): Promise<{ ciphertextBase64: string; ivBase64: string }> {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.importKey(
    'raw',
    toBufferSource(keyBytes),
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  );
  const iv = randomBytes(12);
  const params: AesGcmParams = { name: 'AES-GCM', iv: toBufferSource(iv) };
  if (aad !== undefined) {
    params.additionalData = toBufferSource(utf8ToBytes(aad));
  }
  const ciphertext = await subtle.encrypt(
    params,
    key,
    toBufferSource(utf8ToBytes(JSON.stringify(payload))),
  );
  return {
    ciphertextBase64: toBase64(new Uint8Array(ciphertext)),
    ivBase64: toBase64(iv),
  };
}

export async function aesGcmDecryptJson<T>(
  ciphertextBase64: string,
  ivBase64: string,
  keyBytes: Uint8Array,
  aad?: string,
): Promise<T> {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.importKey(
    'raw',
    toBufferSource(keyBytes),
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  );
  const params: AesGcmParams = {
    name: 'AES-GCM',
    iv: toBufferSource(fromBase64(ivBase64)),
  };
  if (aad !== undefined) {
    params.additionalData = toBufferSource(utf8ToBytes(aad));
  }
  const plaintext = await subtle.decrypt(
    params,
    key,
    toBufferSource(fromBase64(ciphertextBase64)),
  );
  return JSON.parse(bytesToUtf8(new Uint8Array(plaintext))) as T;
}
