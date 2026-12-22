-- Non-superuser application role subject to Row-Level Security
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    CREATE ROLE app_user LOGIN PASSWORD 'app_user_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

-- Core tenant table
CREATE TABLE IF NOT EXISTS tenants (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  current_vault_epoch integer NOT NULL DEFAULT 1,
  rotation_required boolean NOT NULL DEFAULT false,
  shredded_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Tenant-scoped roles with fixed capability types and customizable display names
CREATE TABLE IF NOT EXISTS roles (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  capability text NOT NULL CHECK (capability IN ('RecordHolder', 'TenantAdmin', 'TenantManager')),
  display_name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, capability)
);

-- Members belonging to a tenant
CREATE TABLE IF NOT EXISTS members (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  email text NOT NULL UNIQUE,
  auth_hash text NOT NULL,
  kdf_salt text NOT NULL,
  public_key text NOT NULL,
  encrypted_private_key text NOT NULL,
  private_key_iv text NOT NULL,
  role_id uuid NOT NULL REFERENCES roles(id),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Employee directory per tenant
CREATE TABLE IF NOT EXISTS employees (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  employee_code text NOT NULL,
  full_name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, employee_code)
);

-- Wrapped Tenant Vault Bundles (per RecordHolder or recovery slot)
CREATE TABLE IF NOT EXISTS tenant_vault_keys (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  epoch integer NOT NULL,
  member_id uuid REFERENCES members(id),
  is_recovery_slot boolean NOT NULL DEFAULT false,
  wrapped_vault_bundle text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (
    (is_recovery_slot = true AND member_id IS NULL) OR
    (is_recovery_slot = false AND member_id IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_tenant_vault_keys_tenant_epoch
  ON tenant_vault_keys (tenant_id, epoch);

-- Encrypted HealthRecords (linked to Employees strictly via keyed HMAC blind index)
CREATE TABLE IF NOT EXISTS health_records (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  employee_blind_index text NOT NULL,
  wrapped_dek text,
  vault_key_epoch integer NOT NULL,
  shredded_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_health_records_tenant_blind
  ON health_records (tenant_id, employee_blind_index);

-- Append-only immutable HealthRecordVersions
CREATE TABLE IF NOT EXISTS health_record_versions (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  health_record_id uuid NOT NULL REFERENCES health_records(id),
  version_number integer NOT NULL,
  ciphertext text NOT NULL,
  iv text NOT NULL,
  created_by_member_id uuid NOT NULL REFERENCES members(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (health_record_id, version_number)
);

-- Tamper-evident per-tenant hash-chained AuditEntries
CREATE TABLE IF NOT EXISTS audit_entries (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  sequence_number bigint NOT NULL,
  actor_member_id uuid,
  actor_role_capability text,
  action text NOT NULL,
  target_type text NOT NULL,
  target_id text,
  outcome text NOT NULL,
  prev_hash text NOT NULL,
  entry_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, sequence_number)
);

-- Grant schema and table privileges to app_user
GRANT USAGE ON SCHEMA public TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  tenants,
  roles,
  members,
  employees,
  tenant_vault_keys,
  health_records,
  health_record_versions,
  audit_entries
TO app_user;

-- Enable and force Row-Level Security on every tenant-scoped table
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;

ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE roles FORCE ROW LEVEL SECURITY;

ALTER TABLE members ENABLE ROW LEVEL SECURITY;
ALTER TABLE members FORCE ROW LEVEL SECURITY;

ALTER TABLE employees ENABLE ROW LEVEL SECURITY;
ALTER TABLE employees FORCE ROW LEVEL SECURITY;

ALTER TABLE tenant_vault_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_vault_keys FORCE ROW LEVEL SECURITY;

ALTER TABLE health_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE health_records FORCE ROW LEVEL SECURITY;

ALTER TABLE health_record_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE health_record_versions FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_entries FORCE ROW LEVEL SECURITY;

-- Drop existing policies for idempotent re-runs
DROP POLICY IF EXISTS tenant_isolation_tenants ON tenants;
DROP POLICY IF EXISTS tenant_isolation_roles ON roles;
DROP POLICY IF EXISTS tenant_isolation_members ON members;
DROP POLICY IF EXISTS tenant_isolation_employees ON employees;
DROP POLICY IF EXISTS tenant_isolation_tenant_vault_keys ON tenant_vault_keys;
DROP POLICY IF EXISTS tenant_isolation_health_records ON health_records;
DROP POLICY IF EXISTS tenant_isolation_health_record_versions ON health_record_versions;
DROP POLICY IF EXISTS tenant_isolation_audit_entries ON audit_entries;

-- Strict tenant isolation policies using app.current_tenant_id
CREATE POLICY tenant_isolation_tenants ON tenants
  USING (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

CREATE POLICY tenant_isolation_roles ON roles
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

CREATE POLICY tenant_isolation_members ON members
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

CREATE POLICY tenant_isolation_employees ON employees
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

CREATE POLICY tenant_isolation_tenant_vault_keys ON tenant_vault_keys
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

CREATE POLICY tenant_isolation_health_records ON health_records
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

CREATE POLICY tenant_isolation_health_record_versions ON health_record_versions
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

CREATE POLICY tenant_isolation_audit_entries ON audit_entries
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- Narrow SECURITY DEFINER lookup solely for pre-auth login/salt by exact email
CREATE OR REPLACE FUNCTION lookup_member_for_auth(p_email text)
RETURNS TABLE (
  member_id uuid,
  tenant_id uuid,
  kdf_salt text,
  auth_hash text,
  public_key text,
  encrypted_private_key text,
  private_key_iv text,
  role_id uuid,
  role_capability text,
  role_display_name text,
  active boolean
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT
    m.id,
    m.tenant_id,
    m.kdf_salt,
    m.auth_hash,
    m.public_key,
    m.encrypted_private_key,
    m.private_key_iv,
    m.role_id,
    r.capability,
    r.display_name,
    m.active
  FROM members m
  JOIN roles r ON r.id = m.role_id
  WHERE m.email = lower(p_email)
  LIMIT 1;
$$;

REVOKE ALL ON FUNCTION lookup_member_for_auth(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_member_for_auth(text) TO app_user;
