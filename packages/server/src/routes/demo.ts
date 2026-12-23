import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import {
  computeAuditEntryHash,
  GENESIS_AUDIT_HASH,
  type AuditEntryRow,
  type AuditService,
} from '../audit/audit-service.js';
import type { RequestAuthenticator } from '../auth/middleware.js';
import type { KeyProviderKind } from '../types.js';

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
  app.get('/demo/vendor-db-view', async (request, reply) => {
    const auth = await authenticate(request, reply);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin' && auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'HealthRecord');
      return reply
        .code(403)
        .send({ error: 'Only TenantAdmins and RecordHolders may inspect the vendor DB view' });
    }

    const [tenantRes, recordsRes, versionsRes, vaultKeysRes, membersRes] = await Promise.all([
      adminPool.query<{
        id: string;
        name: string;
        current_vault_epoch: number;
        rotation_required: boolean;
        shredded_at: Date | null;
        key_provider_kind: KeyProviderKind;
        kms_endpoint: string | null;
        kms_key_uri: string | null;
      }>(
        `SELECT id, name, current_vault_epoch, rotation_required, shredded_at,
                key_provider_kind, kms_endpoint, kms_key_uri
         FROM tenants
         WHERE id = $1
         LIMIT 1`,
        [auth.tenantId],
      ),
      adminPool.query<{
        id: string;
        employee_blind_index: string;
        wrapped_dek: string | null;
        vault_key_epoch: number;
        shredded_at: Date | null;
        created_at: Date;
      }>(
        `SELECT id, employee_blind_index, wrapped_dek, vault_key_epoch, shredded_at, created_at
         FROM health_records
         WHERE tenant_id = $1
         ORDER BY created_at ASC`,
        [auth.tenantId],
      ),
      adminPool.query<{
        id: string;
        health_record_id: string;
        version_number: number;
        ciphertext: string;
        iv: string;
        created_by_member_id: string;
        created_at: Date;
      }>(
        `SELECT id, health_record_id, version_number, ciphertext, iv, created_by_member_id, created_at
         FROM health_record_versions
         WHERE tenant_id = $1
         ORDER BY created_at ASC, version_number ASC`,
        [auth.tenantId],
      ),
      adminPool.query<{
        id: string;
        epoch: number;
        member_id: string | null;
        is_recovery_slot: boolean;
        is_kms_slot: boolean;
        wrapped_vault_bundle: string;
        created_at: Date;
      }>(
        `SELECT id, epoch, member_id, is_recovery_slot, is_kms_slot, wrapped_vault_bundle, created_at
         FROM tenant_vault_keys
         WHERE tenant_id = $1
         ORDER BY epoch DESC, is_kms_slot DESC, is_recovery_slot ASC, created_at ASC`,
        [auth.tenantId],
      ),
      adminPool.query<{
        id: string;
        email: string;
        role_id: string;
        active: boolean;
        kdf_salt: string;
        auth_hash: string;
        encrypted_private_key: string;
        private_key_iv: string;
      }>(
        `SELECT id, email, role_id, active, kdf_salt, auth_hash, encrypted_private_key, private_key_iv
         FROM members
         WHERE tenant_id = $1
         ORDER BY email ASC`,
        [auth.tenantId],
      ),
    ]);

    const tenantRow = tenantRes.rows[0];
    if (!tenantRow) {
      return reply.code(404).send({ error: 'Tenant not found' });
    }

    return reply.send({
      tenant: {
        id: tenantRow.id,
        name: tenantRow.name,
        currentVaultEpoch: tenantRow.current_vault_epoch,
        rotationRequired: tenantRow.rotation_required,
        shreddedAt: tenantRow.shredded_at ? tenantRow.shredded_at.toISOString() : null,
        keyProviderKind: tenantRow.key_provider_kind,
        kmsEndpoint: tenantRow.kms_endpoint,
        kmsKeyUri: tenantRow.kms_key_uri,
      },
      healthRecords: recordsRes.rows.map((r) => ({
        id: r.id,
        employeeBlindIndex: r.employee_blind_index,
        wrappedDek: r.wrapped_dek,
        vaultKeyEpoch: r.vault_key_epoch,
        shreddedAt: r.shredded_at ? r.shredded_at.toISOString() : null,
        createdAt: r.created_at.toISOString(),
      })),
      healthRecordVersions: versionsRes.rows.map((v) => ({
        id: v.id,
        healthRecordId: v.health_record_id,
        versionNumber: v.version_number,
        ciphertext: v.ciphertext,
        iv: v.iv,
        createdByMemberId: v.created_by_member_id,
        createdAt: v.created_at.toISOString(),
      })),
      tenantVaultKeys: vaultKeysRes.rows.map((k) => ({
        id: k.id,
        epoch: k.epoch,
        memberId: k.member_id,
        isRecoverySlot: k.is_recovery_slot,
        isKmsSlot: k.is_kms_slot,
        wrappedVaultBundle: k.wrapped_vault_bundle,
        createdAt: k.created_at.toISOString(),
      })),
      members: membersRes.rows.map((m) => ({
        id: m.id,
        email: m.email,
        roleId: m.role_id,
        active: m.active,
        kdfSalt: m.kdf_salt,
        authHash: m.auth_hash,
        encryptedPrivateKey: m.encrypted_private_key,
        privateKeyIv: m.private_key_iv,
      })),
    });
  });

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
