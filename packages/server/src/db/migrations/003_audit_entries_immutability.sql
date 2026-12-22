-- Enforce append-only immutability on audit_entries for app_user at both privilege and trigger layers
REVOKE UPDATE, DELETE ON audit_entries FROM app_user;

CREATE OR REPLACE FUNCTION prevent_audit_entry_mutation_for_app_user()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF current_user = 'app_user' THEN
    RAISE EXCEPTION 'audit_entries rows are immutable for app_user and cannot be updated or deleted';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_entries_immutable_app_user ON audit_entries;

CREATE TRIGGER trg_audit_entries_immutable_app_user
BEFORE UPDATE OR DELETE ON audit_entries
FOR EACH ROW
EXECUTE FUNCTION prevent_audit_entry_mutation_for_app_user();
