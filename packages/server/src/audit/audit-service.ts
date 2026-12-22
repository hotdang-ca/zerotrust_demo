import { createHash, randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import type { AuthTokenPayload } from '../auth/jwt.js';
import { withTenantTransaction } from '../db/pool.js';
import type { RoleCapability } from '../types.js';
import type { ExternalCheckpointStore, SignedAuditCheckpoint } from './checkpoint-store.js';

export const GENESIS_AUDIT_HASH = '0'.repeat(64);

export type AuditAction =
  'READ' | 'WRITE' | 'SHRED' | 'KEY_GRANT' | 'KEY_REVOKE' | 'KEY_ROTATE' | 'RECOVERY' | 'DENIED';

export type AuditOutcome = 'ALLOWED' | 'DENIED';

export type AuditTargetType =
  'HealthRecord' | 'TenantVaultKey' | 'AuditEntry' | 'Member' | 'Tenant' | 'Role' | 'Employee';

export interface AppendAuditInput {
  tenantId: string;
  actorMemberId: string | null;
  actorRoleCapability: RoleCapability | null;
  action: AuditAction;
  targetType: AuditTargetType;
  targetId: string | null;
  outcome: AuditOutcome;
}

export interface AuditEntryRecord {
  id: string;
  tenantId: string;
  sequenceNumber: number;
  actorMemberId: string | null;
  actorRoleCapability: RoleCapability | null;
  action: string;
  targetType: string;
  targetId: string | null;
  outcome: string;
  prevHash: string;
  entryHash: string;
  createdAt: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  chainValid: boolean;
  checkpointValid: boolean;
  entryCount: number;
  latestSequenceNumber: number;
  latestEntryHash: string | null;
  brokenSequenceNumber: number | null;
  checkpoint: SignedAuditCheckpoint | null;
  issues: string[];
}

export interface AuditEntryRow {
  id: string;
  tenant_id: string;
  sequence_number: string | number;
  actor_member_id: string | null;
  actor_role_capability: RoleCapability | null;
  action: string;
  target_type: string;
  target_id: string | null;
  outcome: string;
  prev_hash: string;
  entry_hash: string;
  created_at: Date;
}

export interface AuditHashFields {
  tenantId: string;
  sequenceNumber: number;
  actorMemberId: string | null;
  actorRoleCapability: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
  outcome: string;
  prevHash: string;
  createdAt: string;
}

export function computeAuditEntryHash(fields: AuditHashFields): string {
  const canonical = JSON.stringify({
    tenant_id: fields.tenantId,
    sequence_number: fields.sequenceNumber,
    actor_member_id: fields.actorMemberId,
    actor_role_capability: fields.actorRoleCapability,
    action: fields.action,
    target_type: fields.targetType,
    target_id: fields.targetId,
    outcome: fields.outcome,
    prev_hash: fields.prevHash,
    created_at: fields.createdAt,
  });
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function toAuditEntryRecord(row: AuditEntryRow): AuditEntryRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    sequenceNumber: Number(row.sequence_number),
    actorMemberId: row.actor_member_id,
    actorRoleCapability: row.actor_role_capability,
    action: row.action,
    targetType: row.target_type,
    targetId: row.target_id,
    outcome: row.outcome,
    prevHash: row.prev_hash,
    entryHash: row.entry_hash,
    createdAt: row.created_at.toISOString(),
  };
}

export class AuditService {
  constructor(
    private readonly appPool: Pool,
    private readonly checkpointStore: ExternalCheckpointStore,
  ) {}

  async appendInTransaction(
    client: PoolClient,
    input: AppendAuditInput,
  ): Promise<AuditEntryRecord> {
    // Serialize per-Tenant audit appends to guarantee contiguous sequence_number and valid hash linkage
    await client.query(`SELECT id FROM tenants WHERE id = $1 FOR UPDATE`, [input.tenantId]);

    const { rows: tipRows } = await client.query<{
      sequence_number: string | number;
      entry_hash: string;
    }>(
      `SELECT sequence_number, entry_hash
       FROM audit_entries
       WHERE tenant_id = $1
       ORDER BY sequence_number DESC
       LIMIT 1`,
      [input.tenantId],
    );

    const sequenceNumber = tipRows.length > 0 ? Number(tipRows[0]!.sequence_number) + 1 : 1;
    const prevHash = tipRows.length > 0 ? tipRows[0]!.entry_hash : GENESIS_AUDIT_HASH;
    const createdAt = new Date().toISOString();

    const entryHash = computeAuditEntryHash({
      tenantId: input.tenantId,
      sequenceNumber,
      actorMemberId: input.actorMemberId,
      actorRoleCapability: input.actorRoleCapability,
      action: input.action,
      targetType: input.targetType,
      targetId: input.targetId,
      outcome: input.outcome,
      prevHash,
      createdAt,
    });

    const id = randomUUID();
    const { rows } = await client.query<AuditEntryRow>(
      `INSERT INTO audit_entries (
         id,
         tenant_id,
         sequence_number,
         actor_member_id,
         actor_role_capability,
         action,
         target_type,
         target_id,
         outcome,
         prev_hash,
         entry_hash,
         created_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::timestamptz)
       RETURNING
         id,
         tenant_id,
         sequence_number,
         actor_member_id,
         actor_role_capability,
         action,
         target_type,
         target_id,
         outcome,
         prev_hash,
         entry_hash,
         created_at`,
      [
        id,
        input.tenantId,
        sequenceNumber,
        input.actorMemberId,
        input.actorRoleCapability,
        input.action,
        input.targetType,
        input.targetId,
        input.outcome,
        prevHash,
        entryHash,
        createdAt,
      ],
    );

    return toAuditEntryRecord(rows[0]!);
  }

  commitCheckpoint(entry: AuditEntryRecord): SignedAuditCheckpoint {
    return this.checkpointStore.recordCheckpoint({
      tenantId: entry.tenantId,
      sequenceNumber: entry.sequenceNumber,
      entryHash: entry.entryHash,
      timestamp: entry.createdAt,
    });
  }

  async withAuditedTenantTransaction<T>(
    tenantId: string,
    fn: (
      client: PoolClient,
      recordAudit: (input: Omit<AppendAuditInput, 'tenantId'>) => Promise<AuditEntryRecord>,
    ) => Promise<T>,
  ): Promise<T> {
    const pendingEntries: AuditEntryRecord[] = [];
    const result = await withTenantTransaction(this.appPool, tenantId, async (client) => {
      const recordAudit = async (input: Omit<AppendAuditInput, 'tenantId'>) => {
        const entry = await this.appendInTransaction(client, { ...input, tenantId });
        pendingEntries.push(entry);
        return entry;
      };
      return fn(client, recordAudit);
    });
    for (const entry of pendingEntries) {
      this.commitCheckpoint(entry);
    }
    return result;
  }

  async recordStandalone(input: AppendAuditInput): Promise<AuditEntryRecord> {
    return this.withAuditedTenantTransaction(input.tenantId, (_client, recordAudit) =>
      recordAudit({
        actorMemberId: input.actorMemberId,
        actorRoleCapability: input.actorRoleCapability,
        action: input.action,
        targetType: input.targetType,
        targetId: input.targetId,
        outcome: input.outcome,
      }),
    );
  }

  async recordDenied(
    auth: AuthTokenPayload,
    targetType: AuditTargetType,
    targetId: string | null = null,
  ): Promise<AuditEntryRecord> {
    return this.recordStandalone({
      tenantId: auth.tenantId,
      actorMemberId: auth.sub,
      actorRoleCapability: auth.roleCapability,
      action: 'DENIED',
      targetType,
      targetId,
      outcome: 'DENIED',
    });
  }

  async listEntries(tenantId: string): Promise<{
    entries: AuditEntryRecord[];
    latestCheckpoint: SignedAuditCheckpoint | null;
  }> {
    const entries = await withTenantTransaction(this.appPool, tenantId, async (client) => {
      const { rows } = await client.query<AuditEntryRow>(
        `SELECT
           id,
           tenant_id,
           sequence_number,
           actor_member_id,
           actor_role_capability,
           action,
           target_type,
           target_id,
           outcome,
           prev_hash,
           entry_hash,
           created_at
         FROM audit_entries
         ORDER BY sequence_number ASC`,
      );
      return rows.map(toAuditEntryRecord);
    });

    const latestCheckpoint = this.checkpointStore.getLatestCheckpoint(tenantId);
    return { entries, latestCheckpoint };
  }

  async verifyTenantChain(tenantId: string): Promise<AuditVerificationResult> {
    const { entries, latestCheckpoint } = await this.listEntries(tenantId);
    const issues: string[] = [];
    let chainValid = true;
    let brokenSequenceNumber: number | null = null;

    if (entries.length === 0) {
      if (latestCheckpoint) {
        issues.push(
          `Database audit chain is empty, but external checkpoint expects sequence ${latestCheckpoint.sequenceNumber}`,
        );
        return {
          valid: false,
          chainValid: false,
          checkpointValid: false,
          entryCount: 0,
          latestSequenceNumber: 0,
          latestEntryHash: null,
          brokenSequenceNumber: 1,
          checkpoint: latestCheckpoint,
          issues,
        };
      }
      return {
        valid: true,
        chainValid: true,
        checkpointValid: true,
        entryCount: 0,
        latestSequenceNumber: 0,
        latestEntryHash: null,
        brokenSequenceNumber: null,
        checkpoint: null,
        issues: [],
      };
    }

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i]!;
      const expectedSeq = i + 1;
      const expectedPrevHash = i === 0 ? GENESIS_AUDIT_HASH : entries[i - 1]!.entryHash;

      if (entry.sequenceNumber !== expectedSeq) {
        chainValid = false;
        brokenSequenceNumber ??= expectedSeq;
        issues.push(
          `Sequence gap or reordering at index ${i}: expected sequence ${expectedSeq}, found ${entry.sequenceNumber}`,
        );
      }

      if (entry.prevHash !== expectedPrevHash) {
        chainValid = false;
        brokenSequenceNumber ??= entry.sequenceNumber;
        issues.push(
          `Broken prev_hash link at sequence ${entry.sequenceNumber}: expected ${expectedPrevHash}, found ${entry.prevHash}`,
        );
      }

      const recomputedHash = computeAuditEntryHash({
        tenantId: entry.tenantId,
        sequenceNumber: entry.sequenceNumber,
        actorMemberId: entry.actorMemberId,
        actorRoleCapability: entry.actorRoleCapability,
        action: entry.action,
        targetType: entry.targetType,
        targetId: entry.targetId,
        outcome: entry.outcome,
        prevHash: entry.prevHash,
        createdAt: entry.createdAt,
      });

      if (entry.entryHash !== recomputedHash) {
        chainValid = false;
        brokenSequenceNumber ??= entry.sequenceNumber;
        issues.push(
          `Hash mismatch at sequence ${entry.sequenceNumber}: stored entry_hash does not match recomputed SHA-256`,
        );
      }
    }

    const lastEntry = entries[entries.length - 1]!;
    let checkpointValid = true;

    if (!latestCheckpoint) {
      checkpointValid = false;
      issues.push('External Ed25519 checkpoint is missing for non-empty audit chain');
    } else {
      if (!this.checkpointStore.verifyCheckpointSignature(latestCheckpoint)) {
        checkpointValid = false;
        issues.push('External Ed25519 checkpoint signature verification failed');
      }
      if (latestCheckpoint.sequenceNumber !== lastEntry.sequenceNumber) {
        checkpointValid = false;
        issues.push(
          `External checkpoint sequence mismatch: checkpoint has ${latestCheckpoint.sequenceNumber}, database tip has ${lastEntry.sequenceNumber}`,
        );
      }
      if (latestCheckpoint.entryHash !== lastEntry.entryHash) {
        checkpointValid = false;
        issues.push(
          `External checkpoint entry_hash mismatch: checkpoint has ${latestCheckpoint.entryHash}, database tip has ${lastEntry.entryHash}`,
        );
      }
    }

    return {
      valid: chainValid && checkpointValid,
      chainValid,
      checkpointValid,
      entryCount: entries.length,
      latestSequenceNumber: lastEntry.sequenceNumber,
      latestEntryHash: lastEntry.entryHash,
      brokenSequenceNumber,
      checkpoint: latestCheckpoint,
      issues,
    };
  }
}
