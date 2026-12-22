import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import type { AuditService } from '../audit/audit-service.js';
import { authenticateRequest } from '../auth/middleware.js';
import { withTenantTransaction } from '../db/pool.js';

interface CreateEmployeeBody {
  employeeCode?: string;
  fullName?: string;
}

interface EmployeeRow {
  id: string;
  tenant_id: string;
  employee_code: string;
  full_name: string;
  created_at: Date;
}

function toEmployeeDto(row: EmployeeRow) {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    employeeCode: row.employee_code,
    fullName: row.full_name,
    createdAt: row.created_at.toISOString(),
  };
}

export function registerEmployeeRoutes(
  app: FastifyInstance,
  appPool: Pool,
  auditService: AuditService,
  jwtSecret: string,
): void {
  app.post<{ Body: CreateEmployeeBody }>('/employees', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin') {
      await auditService.recordDenied(auth, 'Employee');
      return reply.code(403).send({ error: 'Only TenantAdmins may create Employees' });
    }

    const employeeCode = request.body?.employeeCode?.trim();
    const fullName = request.body?.fullName?.trim();
    if (!employeeCode || !fullName) {
      return reply.code(400).send({ error: 'employeeCode and fullName are required' });
    }

    const employee = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const id = randomUUID();
      const { rows } = await client.query<EmployeeRow>(
        `INSERT INTO employees (id, tenant_id, employee_code, full_name)
         VALUES ($1, $2, $3, $4)
         RETURNING id, tenant_id, employee_code, full_name, created_at`,
        [id, auth.tenantId, employeeCode, fullName],
      );
      return toEmployeeDto(rows[0]!);
    });

    return reply.code(201).send(employee);
  });

  app.get('/employees', async (request, reply) => {
    const auth = authenticateRequest(request, reply, jwtSecret);
    if (!auth) return;

    if (auth.roleCapability !== 'TenantAdmin' && auth.roleCapability !== 'RecordHolder') {
      await auditService.recordDenied(auth, 'Employee');
      return reply
        .code(403)
        .send({ error: 'Only TenantAdmins and RecordHolders may view Employees' });
    }

    const employees = await withTenantTransaction(appPool, auth.tenantId, async (client) => {
      const { rows } = await client.query<EmployeeRow>(
        `SELECT id, tenant_id, employee_code, full_name, created_at
         FROM employees
         ORDER BY employee_code ASC`,
      );
      return rows.map(toEmployeeDto);
    });

    return reply.send({ employees });
  });
}
