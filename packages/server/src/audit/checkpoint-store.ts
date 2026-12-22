import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

export interface SignedAuditCheckpoint {
  tenantId: string;
  sequenceNumber: number;
  entryHash: string;
  timestamp: string;
  signatureBase64: string;
  publicKeyBase64: string;
}

export interface CheckpointPayload {
  tenantId: string;
  sequenceNumber: number;
  entryHash: string;
  timestamp: string;
}

function canonicalCheckpointPayload(payload: CheckpointPayload): Buffer {
  return Buffer.from(
    JSON.stringify({
      tenant_id: payload.tenantId,
      sequence_number: payload.sequenceNumber,
      entry_hash: payload.entryHash,
      timestamp: payload.timestamp,
    }),
    'utf8',
  );
}

export interface CheckpointStoreOptions {
  filePath: string;
  keyFilePath?: string;
  privateKey?: KeyObject;
  publicKey?: KeyObject;
}

export class ExternalCheckpointStore {
  private readonly filePath: string;
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  private readonly publicKeyBase64: string;

  constructor(options: CheckpointStoreOptions) {
    this.filePath = options.filePath;
    if (options.privateKey && options.publicKey) {
      this.privateKey = options.privateKey;
      this.publicKey = options.publicKey;
    } else {
      const keyFilePath = options.keyFilePath ?? `${options.filePath}.key.pem`;
      if (existsSync(keyFilePath)) {
        const pem = readFileSync(keyFilePath, 'utf8');
        this.privateKey = createPrivateKey(pem);
        this.publicKey = createPublicKey(this.privateKey);
      } else {
        const pair = generateKeyPairSync('ed25519');
        this.privateKey = pair.privateKey;
        this.publicKey = pair.publicKey;
        mkdirSync(dirname(keyFilePath), { recursive: true });
        writeFileSync(
          keyFilePath,
          this.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
          { encoding: 'utf8', mode: 0o600 },
        );
      }
    }
    this.publicKeyBase64 = this.publicKey
      .export({ type: 'spki', format: 'der' })
      .toString('base64');
  }

  getFilePath(): string {
    return this.filePath;
  }

  getPublicKeyBase64(): string {
    return this.publicKeyBase64;
  }

  recordCheckpoint(payload: CheckpointPayload): SignedAuditCheckpoint {
    const data = canonicalCheckpointPayload(payload);
    const signature = cryptoSign(null, data, this.privateKey);
    const checkpoint: SignedAuditCheckpoint = {
      tenantId: payload.tenantId,
      sequenceNumber: payload.sequenceNumber,
      entryHash: payload.entryHash,
      timestamp: payload.timestamp,
      signatureBase64: signature.toString('base64'),
      publicKeyBase64: this.publicKeyBase64,
    };

    mkdirSync(dirname(this.filePath), { recursive: true });
    appendFileSync(this.filePath, `${JSON.stringify(checkpoint)}\n`, 'utf8');
    return checkpoint;
  }

  getLatestCheckpoint(tenantId: string): SignedAuditCheckpoint | null {
    if (!existsSync(this.filePath)) {
      return null;
    }

    const content = readFileSync(this.filePath, 'utf8');
    const lines = content.split('\n').filter((line) => line.trim().length > 0);

    let latest: SignedAuditCheckpoint | null = null;
    for (const line of lines) {
      let parsed: SignedAuditCheckpoint;
      try {
        parsed = JSON.parse(line) as SignedAuditCheckpoint;
      } catch {
        continue;
      }
      if (parsed.tenantId === tenantId) {
        if (!latest || parsed.sequenceNumber >= latest.sequenceNumber) {
          latest = parsed;
        }
      }
    }

    return latest;
  }

  verifyCheckpointSignature(checkpoint: SignedAuditCheckpoint): boolean {
    if (checkpoint.publicKeyBase64 !== this.publicKeyBase64) {
      return false;
    }
    try {
      const data = canonicalCheckpointPayload({
        tenantId: checkpoint.tenantId,
        sequenceNumber: checkpoint.sequenceNumber,
        entryHash: checkpoint.entryHash,
        timestamp: checkpoint.timestamp,
      });
      const signature = Buffer.from(checkpoint.signatureBase64, 'base64');
      return cryptoVerify(null, data, this.publicKey, signature);
    } catch {
      return false;
    }
  }
}
