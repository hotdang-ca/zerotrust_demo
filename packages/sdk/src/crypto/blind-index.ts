import { fromBase64, toBufferSource, utf8ToBytes } from './encoding.js';

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function computeEmployeeBlindIndex(
  blindIndexKeyBase64: string,
  employeeId: string,
): Promise<string> {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.importKey(
    'raw',
    toBufferSource(fromBase64(blindIndexKeyBase64)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const canonicalId = employeeId.trim().toLowerCase();
  const signature = await subtle.sign('HMAC', key, toBufferSource(utf8ToBytes(canonicalId)));
  return bytesToHex(new Uint8Array(signature));
}
