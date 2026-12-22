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

/**
 * Mints a new Tenant Vault Bundle for `epoch + 1` with a fresh 256-bit `vaultKey`
 * so revoked RecordHolders cannot unwrap re-wrapped or newly created DEKs.
 *
 * Blind-index rotation scope (spec.md / ADR-0002): `blindIndexKeyBase64` is
 * intentionally retained across Vault Key epochs so existing `employee_blind_index`
 * digests remain searchable without re-indexing every Employee record. A revoked
 * RecordHolder with a cached prior-epoch bundle still cannot query the API (403)
 * and cannot decrypt any re-wrapped or newly written HealthRecord DEK.
 */
export function rotateVaultBundle(currentBundle: TenantVaultBundle): TenantVaultBundle {
  return {
    epoch: currentBundle.epoch + 1,
    vaultKeyBase64: toBase64(randomBytes(32)),
    blindIndexKeyBase64: currentBundle.blindIndexKeyBase64,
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
