-- Additive HYOK (tenant-kms) schema extension

ALTER TABLE tenants
  ADD COLUMN IF NOT EXISTS key_provider_kind text NOT NULL DEFAULT 'client-asymmetric';

ALTER TABLE tenants
  ADD COLUMN IF NOT EXISTS kms_endpoint text;

ALTER TABLE tenants
  ADD COLUMN IF NOT EXISTS kms_key_uri text;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'tenants'::regclass
      AND conname = 'tenants_key_provider_kind_check'
  ) THEN
    ALTER TABLE tenants
      ADD CONSTRAINT tenants_key_provider_kind_check
      CHECK (key_provider_kind IN ('client-asymmetric', 'tenant-kms'));
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'tenants'::regclass
      AND conname = 'tenants_kms_metadata_check'
  ) THEN
    ALTER TABLE tenants
      ADD CONSTRAINT tenants_kms_metadata_check
      CHECK (
        (key_provider_kind = 'client-asymmetric' AND kms_endpoint IS NULL AND kms_key_uri IS NULL) OR
        (key_provider_kind = 'tenant-kms' AND kms_endpoint IS NOT NULL AND kms_key_uri IS NOT NULL)
      );
  END IF;
END
$$;

ALTER TABLE tenant_vault_keys
  ADD COLUMN IF NOT EXISTS is_kms_slot boolean NOT NULL DEFAULT false;

-- Replace the legacy two-way slot check constraint with a three-way mutually exclusive check
DO $$
DECLARE
  con record;
BEGIN
  FOR con IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'tenant_vault_keys'::regclass
      AND contype = 'c'
      AND conname <> 'tenant_vault_keys_slot_kind_check'
  LOOP
    EXECUTE format('ALTER TABLE tenant_vault_keys DROP CONSTRAINT %I', con.conname);
  END LOOP;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'tenant_vault_keys'::regclass
      AND conname = 'tenant_vault_keys_slot_kind_check'
  ) THEN
    ALTER TABLE tenant_vault_keys
      ADD CONSTRAINT tenant_vault_keys_slot_kind_check
      CHECK (
        (is_recovery_slot = false AND is_kms_slot = false AND member_id IS NOT NULL) OR
        (is_recovery_slot = true  AND is_kms_slot = false AND member_id IS NULL) OR
        (is_recovery_slot = false AND is_kms_slot = true  AND member_id IS NULL)
      );
  END IF;
END
$$;
