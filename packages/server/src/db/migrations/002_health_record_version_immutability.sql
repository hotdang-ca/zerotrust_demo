-- Enforce append-only immutability on health_record_versions at the database layer
CREATE OR REPLACE FUNCTION prevent_health_record_version_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'health_record_versions rows are immutable and cannot be updated or deleted';
END;
$$;

DROP TRIGGER IF EXISTS trg_health_record_versions_immutable ON health_record_versions;

CREATE TRIGGER trg_health_record_versions_immutable
BEFORE UPDATE OR DELETE ON health_record_versions
FOR EACH ROW
EXECUTE FUNCTION prevent_health_record_version_mutation();
