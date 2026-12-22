import type { TenantVaultBundle } from '../types.js';
import { randomBytes, toBase64 } from './encoding.js';
import { aesGcmDecryptJson, aesGcmEncryptJson } from './symmetric.js';

export function generateVaultBundle(epoch: number): TenantVaultBundle {
  return {
    epoch,
    vaultKeyBase64: toBase64(randomBytes(32)),
    blindIndexKeyBase64: toBase64(randomBytes(32)),
  };
}

interface RecoveryWrappedPayload {
  v: 1;
  alg: 'AES-256-GCM-RECOVERY';
  iv: string;
  ciphertext: string;
}

export async function wrapVaultBundleWithRecoveryKey(
  bundle: TenantVaultBundle,
  recoveryKeyBytes: Uint8Array,
): Promise<string> {
  const { ciphertextBase64, ivBase64 } = await aesGcmEncryptJson(
    bundle,
    recoveryKeyBytes,
    `recovery-epoch-${bundle.epoch}`,
  );
  const envelope: RecoveryWrappedPayload = {
    v: 1,
    alg: 'AES-256-GCM-RECOVERY',
    iv: ivBase64,
    ciphertext: ciphertextBase64,
  };
  return JSON.stringify(envelope);
}

export async function unwrapVaultBundleWithRecoveryKey(
  wrappedBundle: string,
  recoveryKeyBytes: Uint8Array,
  expectedEpoch: number,
): Promise<TenantVaultBundle> {
  const envelope = JSON.parse(wrappedBundle) as RecoveryWrappedPayload;
  if (envelope.v !== 1 || envelope.alg !== 'AES-256-GCM-RECOVERY') {
    throw new Error(`Unsupported recovery slot format: ${envelope.alg}`);
  }
  return aesGcmDecryptJson<TenantVaultBundle>(
    envelope.ciphertext,
    envelope.iv,
    recoveryKeyBytes,
    `recovery-epoch-${expectedEpoch}`,
  );
}
