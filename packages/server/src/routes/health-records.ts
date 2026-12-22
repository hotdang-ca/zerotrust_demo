import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import type { AuditEntryRecord, AuditService } from '../audit/audit-service.js';
import { authenticateRequest } from '../auth/middleware.js';
import { withTenantTransaction } from '../db/pool.js';

interface CreateHealthRecordBody {
  id?: string;
  employeeBlindIndex?: string;
  wrappedDek?: string;
  vaultKeyEpoch?: number;
  ciphertext?: string;
  iv?: string;
}

interface AppendVersionBody {
  versionNumber?: number;
  ciphertext?: string;
  iv?: string;
}

interface SearchHealthRecordsQuery {
  blindIndex?: string;
}

interface HealthRecordParams {
  id: string;
}

interface HealthRecordRow {
  id: string;
  tenant_id: string;
  employee_blind_index: string;
  wrapped_dek: string | null;
  vault_key_epoch: number;
  shredded_at: Date | null;
  created_at: Date;
}

interface HealthRecordVersionRow {
  id: string;
  health_record_id: string;
  version_number: number;
  ciphertext: string;
  iv: string;
  created_by_member_id: string;
  created_at: Date;
}

function toVersionDto(row: HealthRecordVersionRow) {
  return {
    id: row.id,
    versionNumber: row.version_number,
    ciphertext: row.ciphertext,
    iv: row.iv,
    createdByMemberId: row.created_by_member_id,
    createdAt: row.created_at.toISOString(),
  };
}

function toRecordDto(row: HealthRecordRow, versions: HealthRecordVersionRow[]) {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    employeeBlindIndex: row.employee_blind_index,
    wrappedDek: row.wrapped_dek,
    vaultKeyEpoch: row.vault_key_epoch,
    shreddedAt: row.shredded_at ? row.shredded_at.toISOString() : null,
    createdAt: row.created_at.toISOString(),
    versions: versions.map(toVersionDto),
  };
}

async function fetchRecordVersions(
  client: import('pg').PoolClient,
  healthRecordId: string,
): Promise<HealthRecordVersionRow[]> {
  const { rows } = await client.query<HealthRecordVersionRow>(
    `SELECT id, health_record_id, version_number, ciphertext, iv, created_by_member_id, created_at
     FROM health_record_versions
     WHERE health_record_id = $1
     ORDER BY version_number ASC`,
    [healthRecordId],
  );
  return rows;
}

export function registerHealthRecordRoutes(
  app: FastifyInstance,
  appPool: Pool,
  auditService: AuditService,
  jwtSecret: string,
): void {
  app.post<{ Body: CreateHealthRecordBody }>('/health-records', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'HealthRecord', request.body?.id ?? null);
      return reply.code(403).send({ error: 'Only RecordHolders may create HealthRecords' });
    }

    const body = request.body;
    if (
      !body?.id ||
      !body.employeeBlindIndex ||
      !body.wrappedDek ||
      typeof body.vaultKeyEpoch !== 'number' ||
      !Number.isInteger(body.vaultKeyEpoch) ||
      body.vaultKeyEpoch < 1 ||
      !body.ciphertext ||
      !body.iv
    ) {
      return reply.code(400).send({ error: 'Missing required HealthRecord encryption fields' });
    }

    const result = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows: tenantRows } = await client.query<{
        current_vault_epoch: number;
        shredded_at: Date | null;
      }>(`SELECT current_vault_epoch, shredded_at FROM tenants WHERE id = $1 LIMIT 1`, [
        auth.tenantId,
      ]);

      const tenant = tenantRows[0];
      if (!tenant || tenant.shredded_at) {
        return { status: 409 as const, error: 'Tenant is shredded or unavailable' };
      }
      if (body.vaultKeyEpoch !== tenant.current_vault_epoch) {
        return {
          status: 409 as const,
          error: `Vault key epoch mismatch: expected active epoch ${tenant.current_vault_epoch}`,
        };
      }

      const { rows: recordRows } = await client.query<HealthRecordRow>(
        `INSERT INTO health_records (
           id, tenant_id, employee_blind_index, wrapped_dek, vault_key_epoch
         )
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, tenant_id, employee_blind_index, wrapped_dek, vault_key_epoch, shredded_at, created_at`,
        [body.id, auth.tenantId, body.employeeBlindIndex, body.wrappedDek, body.vaultKeyEpoch],
      );

      const versionId = randomUUID();
      const { rows: versionRows } = await client.query<HealthRecordVersionRow>(
        `INSERT INTO health_record_versions (
           id, tenant_id, health_record_id, version_number, ciphertext, iv, created_by_member_id
         )
         VALUES ($1, $2, $3, 1, $4, $5, $6)
         RETURNING id, health_record_id, version_number, ciphertext, iv, created_by_member_id, created_at`,
        [versionId, auth.tenantId, body.id, body.ciphertext, body.iv, auth.sub],
      );

      const auditEntry = await auditService.appendInTransaction(client, {
        tenantId: auth.tenantId,
        actorMemberId: auth.sub,
        actorRoleCapability: auth.roleCapability,
        action: 'WRITE',
        targetType: 'HealthRecord',
        targetId: recordRows[0]!.id,
        outcome: 'ALLOWED',
      });

      return { status: 201 as const, record: toRecordDto(recordRows[0]!, versionRows), auditEntry };
    });

    if (result.status !== 201) {
      return reply.code(result.status).send({ error: result.error });
    }

    auditService.commitCheckpoint(result.auditEntry);
    return reply.code(201).send(result.record);
  });

  app.get<{ Querystring: SearchHealthRecordsQuery }>('/health-records', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'HealthRecord');
      return reply.code(403).send({ error: 'Only RecordHolders may search HealthRecords' });
    }

    const blindIndex = request.query?.blindIndex?.trim();
    if (!blindIndex) {
      return reply.code(400).send({ error: 'blindIndex query parameter is required' });
    }

    const { records, auditEntry } = await withTenantTransaction(
      appPool,
      auth.tenantId,
      async (client) => {
        const { rows: recordRows } = await client.query<HealthRecordRow>(
          `SELECT id, tenant_id, employee_blind_index, wrapped_dek, vault_key_epoch, shredded_at, created_at
           FROM health_records
           WHERE employee_blind_index = $1
           ORDER BY created_at ASC`,
          [blindIndex],
        );

        let mappedRecords: ReturnType<typeof toRecordDto>[] = [];
        if (recordRows.length > 0) {
          const recordIds = recordRows.map((r) => r.id);
          const { rows: versionRows } = await client.query<HealthRecordVersionRow>(
            `SELECT id, health_record_id, version_number, ciphertext, iv, created_by_member_id, created_at
             FROM health_record_versions
             WHERE health_record_id = ANY($1::uuid[])
             ORDER BY version_number ASC`,
            [recordIds],
          );

          const versionsByRecord = new Map<string, HealthRecordVersionRow[]>();
          for (const v of versionRows) {
            const list = versionsByRecord.get(v.health_record_id) ?? [];
            list.push(v);
            versionsByRecord.set(v.health_record_id, list);
          }

          mappedRecords = recordRows.map((r) => toRecordDto(r, versionsByRecord.get(r.id) ?? []));
        }

        const entry = await auditService.appendInTransaction(client, {
          tenantId: auth.tenantId,
          actorMemberId: auth.sub,
          actorRoleCapability: auth.roleCapability,
          action: 'READ',
          targetType: 'HealthRecord',
          targetId: null,
          outcome: 'ALLOWED',
        });

        return { records: mappedRecords, auditEntry: entry };
      },
    );

    auditService.commitCheckpoint(auditEntry);
    return reply.send({ records });
  });

  app.get<{ Params: HealthRecordParams }>('/health-records/:id', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'HealthRecord', request.params.id);
      return reply.code(403).send({ error: 'Only RecordHolders may read HealthRecords' });
    }

    const result = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows: recordRows } = await client.query<HealthRecordRow>(
        `SELECT id, tenant_id, employee_blind_index, wrapped_dek, vault_key_epoch, shredded_at, created_at
         FROM health_records
         WHERE id = $1
         LIMIT 1`,
        [request.params.id],
      );

      if (recordRows.length === 0) {
        const auditEntry = await auditService.appendInTransaction(client, {
          tenantId: auth.tenantId,
          actorMemberId: auth.sub,
          actorRoleCapability: auth.roleCapability,
          action: 'DENIED',
          targetType: 'HealthRecord',
          targetId: request.params.id,
          outcome: 'DENIED',
        });
        return { record: null, auditEntry };
      }

      const versionRows = await fetchRecordVersions(client, request.params.id);
      const auditEntry = await auditService.appendInTransaction(client, {
        tenantId: auth.tenantId,
        actorMemberId: auth.sub,
        actorRoleCapability: auth.roleCapability,
        action: 'READ',
        targetType: 'HealthRecord',
        targetId: request.params.id,
        outcome: 'ALLOWED',
      });

      return { record: toRecordDto(recordRows[0]!, versionRows), auditEntry };
    });

    auditService.commitCheckpoint(result.auditEntry);

    if (!result.record) {
      return reply.code(404).send({ error: 'HealthRecord not found' });
    }

    return reply.send(result.record);
  });

  app.post<{ Params: HealthRecordParams; Body: AppendVersionBody }>(
    '/health-records/:id/versions',
    async (request, reply) => {
      const auth = authenticateRequest(request, reply, jwtSecret);
      if (!auth) return;

      if (auth.roleCapability !== 'RecordHolder') {
        await auditService.recordDenied(auth, 'HealthRecord', request.params.id);
        return reply
          .code(403)
          .send({ error: 'Only RecordHolders may append HealthRecordVersions' });
      }

      const body = request.body;
      if (
        typeof body?.versionNumber !== 'number' ||
        !Number.isInteger(body.versionNumber) ||
        body.versionNumber < 1 ||
        !body.ciphertext ||
        !body.iv
      ) {
        return reply
          .code(400)
          .send({ error: 'versionNumber (>= 1), ciphertext, and iv are required' });
      }

      const result = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
        const { rows: recordRows } = await client.query<HealthRecordRow>(
          `SELECT id, tenant_id, employee_blind_index, wrapped_dek, vault_key_epoch, shredded_at, created_at
           FROM health_records
           WHERE id = $1
           FOR UPDATE`,
          [request.params.id],
        );

        if (recordRows.length === 0) {
          const auditEntry = await auditService.appendInTransaction(client, {
            tenantId: auth.tenantId,
            actorMemberId: auth.sub,
            actorRoleCapability: auth.roleCapability,
            action: 'DENIED',
            targetType: 'HealthRecord',
            targetId: request.params.id,
            outcome: 'DENIED',
          });
          return { status: 404 as const, error: 'HealthRecord not found', auditEntry };
        }

        const recordRow = recordRows[0]!;
        if (recordRow.shredded_at || !recordRow.wrapped_dek) {
          return {
            status: 409 as const,
            error: 'Cannot version a shredded HealthRecord',
            auditEntry: null as AuditEntryRecord | null,
          };
        }

        const { rows: maxRows } = await client.query<{ max_version: number }>(
          `SELECT COALESCE(MAX(version_number), 0)::int AS max_version
           FROM health_record_versions
           WHERE health_record_id = $1`,
          [recordRow.id],
        );
        const expectedVersion = (maxRows[0]?.max_version ?? 0) + 1;
        if (body.versionNumber !== expectedVersion) {
          return {
            status: 409 as const,
            error: `Version conflict: expected version ${expectedVersion}`,
            auditEntry: null as AuditEntryRecord | null,
          };
        }

        const versionId = randomUUID();
        await client.query(
          `INSERT INTO health_record_versions (
             id, tenant_id, health_record_id, version_number, ciphertext, iv, created_by_member_id
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [
            versionId,
            auth.tenantId,
            recordRow.id,
            body.versionNumber,
            body.ciphertext,
            body.iv,
            auth.sub,
          ],
        );

        const versionRows = await fetchRecordVersions(client, recordRow.id);
        const auditEntry = await auditService.appendInTransaction(client, {
          tenantId: auth.tenantId,
          actorMemberId: auth.sub,
          actorRoleCapability: auth.roleCapability,
          action: 'WRITE',
          targetType: 'HealthRecord',
          targetId: recordRow.id,
          outcome: 'ALLOWED',
        });

        return { status: 201 as const, record: toRecordDto(recordRow, versionRows), auditEntry };
      });

      if (result.auditEntry) {
        auditService.commitCheckpoint(result.auditEntry);
      }

      if (result.status !== 201) {
        return reply.code(result.status).send({ error: result.error });
      }

      return reply.code(201).send(result.record);
    },
  );
}
