# 02: End-to-end `tenant-kms` HYOK Tenant onboarding, HealthRecord lifecycle, and coexistence

**What to build:** Extend PostgreSQL, the vendor API, and the shared Client SDK so a **Tenant** can onboard in `tenant-kms` (HYOK) mode (storing a single tenant-wide KMS-wrapped Vault Key slot per epoch without **Custodian** **RecoveryShares**), provision new **RecordHolders** who immediately unwrap via **KeyAccessService** without needing an existing **RecordHolder** online, perform the full **HealthRecord** lifecycle, and coexist cleanly with `client-asymmetric` **Tenants**.

**Blocked by:** 01: Standalone KeyAccessService with Local KMS Backend and split-trust Tenant IdP verification

**Status:** ready-for-agent

- [ ] Additive PostgreSQL migration adds `key_provider_kind` (default `'client-asymmetric'`), `kms_endpoint`, and `kms_key_uri` on `tenants`, and `is_kms_slot` on `tenant_vault_keys` with mutually exclusive slot constraints (per-member asymmetric, **Custodian** recovery, or tenant-wide KMS).
- [ ] Onboarding a `tenant-kms` **Tenant** wraps the initial Vault Bundle client-side via **KeyAccessService**, stores the single `is_kms_slot = true` row with zero **Custodian** **RecoveryShares**, and never exposes Azure credentials or unwrapped keys to the vendor API.
- [ ] Newly provisioned `RecordHolder` **Members** in a `tenant-kms` **Tenant** can immediately fetch the shared KMS slot (`GET /keys/vault`), unwrap it via **KeyAccessService**, and create, version, blind-search, decrypt, and per-record crypto-shred **HealthRecords**; `POST /keys/grant`, `GET /keys/recovery-slot`, and `POST /keys/recover` return `409 Conflict` for `tenant-kms` **Tenants**.
- [ ] Automated **HYOK Coexistence & Vendor Breach Proof**: proves a `tenant-kms` **Tenant** and a `client-asymmetric` **Tenant** coexist under PostgreSQL RLS with full cross-**Tenant** isolation, `TenantAdmin`/`TenantManager` receive `403` + `DENIED` **AuditEntries**, and raw SQL dumps contain zero plaintext health data, zero unwrapped keys, zero **Custodian** recovery slots for the HYOK **Tenant**, and zero KMS credentials.
