import type { HealthRecordPayload } from '../types.js';
import { fromBase64, randomBytes, toBase64 } from './encoding.js';
import { aesGcmDecryptJson, aesGcmEncryptJson } from './symmetric.js';

interface WrappedDekEnvelope {
  v: 1;
  alg: 'AES-256-GCM-DEK';
  iv: string;
  ciphertext: string;
}

export function buildHealthRecordDekAad(
  tenantId: string,
  healthRecordId: string,
  vaultKeyEpoch: number,
): string {
  return `v1:tenant:${tenantId}:record:${healthRecordId}:dek:epoch:${vaultKeyEpoch}`;
}

export function buildHealthRecordVersionAad(
  tenantId: string,
  healthRecordId: string,
  versionNumber: number,
): string {
  return `v1:tenant:${tenantId}:record:${healthRecordId}:version:${versionNumber}`;
}

export function generateRecordDek(): Uint8Array {
  return randomBytes(32);
}

export async function wrapRecordDek(
  dekBytes: Uint8Array,
  vaultKeyBase64: string,
  tenantId: string,
  healthRecordId: string,
  vaultKeyEpoch: number,
): Promise<string> {
  const aad = buildHealthRecordDekAad(tenantId, healthRecordId, vaultKeyEpoch);
  const { ciphertextBase64, ivBase64 } = await aesGcmEncryptJson(
    { dekBase64: toBase64(dekBytes) },
    fromBase64(vaultKeyBase64),
    aad,
  );
  const envelope: WrappedDekEnvelope = {
    v: 1,
    alg: 'AES-256-GCM-DEK',
    iv: ivBase64,
    ciphertext: ciphertextBase64,
  };
  return JSON.stringify(envelope);
}

export async function unwrapRecordDek(
  wrappedDek: string,
  vaultKeyBase64: string,
  tenantId: string,
  healthRecordId: string,
  vaultKeyEpoch: number,
): Promise<Uint8Array> {
  const envelope = JSON.parse(wrappedDek) as WrappedDekEnvelope;
  if (envelope.v !== 1 || envelope.alg !== 'AES-256-GCM-DEK') {
    throw new Error(`Unsupported wrapped DEK format: ${envelope.alg}`);
  }
  const aad = buildHealthRecordDekAad(tenantId, healthRecordId, vaultKeyEpoch);
  const { dekBase64 } = await aesGcmDecryptJson<{ dekBase64: string }>(
    envelope.ciphertext,
    envelope.iv,
    fromBase64(vaultKeyBase64),
    aad,
  );
  return fromBase64(dekBase64);
}

export async function encryptHealthRecordVersion(
  payload: HealthRecordPayload,
  dekBytes: Uint8Array,
  tenantId: string,
  healthRecordId: string,
  versionNumber: number,
): Promise<{ ciphertextBase64: string; ivBase64: string }> {
  const aad = buildHealthRecordVersionAad(tenantId, healthRecordId, versionNumber);
  return aesGcmEncryptJson(payload, dekBytes, aad);
}

export async function decryptHealthRecordVersion(
  ciphertextBase64: string,
  ivBase64: string,
  dekBytes: Uint8Array,
  tenantId: string,
  healthRecordId: string,
  versionNumber: number,
): Promise<HealthRecordPayload> {
  const aad = buildHealthRecordVersionAad(tenantId, healthRecordId, versionNumber);
  return aesGcmDecryptJson<HealthRecordPayload>(ciphertextBase64, ivBase64, dekBytes, aad);
}
