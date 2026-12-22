import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import {
  computeAuditEntryHash,
  GENESIS_AUDIT_HASH,
  type AuditEntryRow,
  type AuditService,
} from '../audit/audit-service.js';
import type { RequestAuthenticator } from '../auth/middleware.js';

interface TamperAuditBody {
  mode?: 'single-row' | 'full-chain-rewrite';
  sequenceNumber?: number;
  newOutcome?: string;
  newAction?: string;
}

export function registerDemoRoutes(
  app: FastifyInstance,
  adminPool: Pool,
  auditService: AuditService,
  authenticate: RequestAuthenticator,
): void {
  app.post<{ Body: TamperAuditBody }>('/demo/tamper-audit', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin' && auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'AuditEntry');
      return reply
        .code(403)
        .send({ error: 'Only TenantAdmins and RecordHolders may run demo tamper simulations' });
    }

    const mode = request.body?.mode;
    if (mode !== 'single-row' && mode !== 'full-chain-rewrite') {
      return reply.code(400).send({ error: "mode must be 'single-row' or 'full-chain-rewrite'" });
    }

    const sequenceNumber = request.body?.sequenceNumber ?? 1;
    if (!Number.isInteger(sequenceNumber) || sequenceNumber < 1) {
      return reply.code(400).send({ error: 'sequenceNumber must be a positive integer' });
    }

    const newOutcome = request.body?.newOutcome?.trim() || 'TAMPERED';
    const newAction = request.body?.newAction?.trim() || null;

    const client = await adminPool.connect();
    try {
      await client.query('BEGIN');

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
         WHERE tenant_id = $1
         ORDER BY sequence_number ASC
         FOR UPDATE`,
        [auth.tenantId],
      );

      const targetIndex = rows.findIndex((r) => Number(r.sequence_number) === sequenceNumber);
      if (targetIndex === -1) {
        await client.query('ROLLBACK');
        return reply
          .code(404)
          .send({ error: `AuditEntry at sequence ${sequenceNumber} not found` });
      }

      if (mode === 'single-row') {
        const target = rows[targetIndex]!;
        await client.query(
          `UPDATE audit_entries
           SET outcome = $1,
               action = COALESCE($2, action)
           WHERE id = $3`,
          [newOutcome, newAction, target.id],
        );

        await client.query('COMMIT');
        return reply.send({
          tampered: true,
          mode,
          tenantId: auth.tenantId,
          sequenceNumber,
          rewrittenCount: 1,
        });
      }

      // full-chain-rewrite: alter target row and recompute all hashes from targetIndex onward in SQL
      let prevHash = targetIndex === 0 ? GENESIS_AUDIT_HASH : rows[targetIndex - 1]!.entry_hash;
      let rewrittenCount = 0;

      for (let i = targetIndex; i < rows.length; i++) {
        const row = rows[i]!;
        const updatedOutcome = i === targetIndex ? newOutcome : row.outcome;
        const updatedAction = i === targetIndex && newAction ? newAction : row.action;
        const seq = Number(row.sequence_number);

        const recomputedHash = computeAuditEntryHash({
          tenantId: row.tenant_id,
          sequenceNumber: seq,
          actorMemberId: row.actor_member_id,
          actorRoleCapability: row.actor_role_capability,
          action: updatedAction,
          targetType: row.target_type,
          targetId: row.target_id,
          outcome: updatedOutcome,
          prevHash,
          createdAt: row.created_at.toISOString(),
        });

        await client.query(
          `UPDATE audit_entries
           SET outcome = $1,
               action = $2,
               prev_hash = $3,
               entry_hash = $4
           WHERE id = $5`,
          [updatedOutcome, updatedAction, prevHash, recomputedHash, row.id],
        );

        prevHash = recomputedHash;
        rewrittenCount += 1;
      }

      await client.query('COMMIT');
      return reply.send({
        tampered: true,
        mode,
        tenantId: auth.tenantId,
        sequenceNumber,
        rewrittenCount,
      });
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  });
}
