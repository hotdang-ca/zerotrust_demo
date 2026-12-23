# 03: HYOK kill-switch, Vault Key epoch rotation forward secrecy, and full-Tenant CryptoShredding

**What to build:** Complete the HYOK key lifecycle by supporting Vault Key epoch rotation and full-**Tenant** **CryptoShredding** for `tenant-kms` **Tenants**, and prove instant **TenantMasterKey** kill-switch revocation, forward secrecy against cached prior-epoch Vault Bundles, and vendor-side shredding without Azure access.

**Blocked by:** 02: End-to-end `tenant-kms` HYOK Tenant onboarding, HealthRecord lifecycle, and coexistence

**Status:** ready-for-agent

- [ ] `GET /keys/rotation-context` and `POST /keys/rotate` support `tenant-kms` **Tenants** by accepting a single new epoch `v+1` KMS-wrapped Vault Bundle slot plus exact-set re-wrapped active DEKs, deleting prior-epoch slots, clearing `rotation_required`, and recording a `KEY_ROTATE` **AuditEntry**.
- [ ] Automated **Instant HYOK Kill-Switch Proof**: disabling the **TenantMasterKey** in **KeyAccessService** immediately causes **HealthRecord** decryption to fail without modifying PostgreSQL, and re-enabling the key immediately restores decryption; revoking a **Member** in **KeyAccessService** immediately blocks their decryption even if their vendor session is still active.
- [ ] Automated **HYOK Forward Secrecy Proof**: revoking a `RecordHolder` and rotating the Vault Key to epoch `v+1` via **KeyAccessService** re-wraps all active DEKs so the revoked **Member**'s previously cached `v1` Vault Bundle cannot unwrap `v2` DEKs from a raw SQL dump.
- [ ] Automated **HYOK Full-Tenant CryptoShredding Proof**: `TenantAdmin` triggers `POST /tenant/shred` on a `tenant-kms` **Tenant**, destroying the KMS slot in `tenant_vault_keys` and all `wrapped_dek` values without contacting **KeyAccessService** or Azure, logging `SHRED`, and keeping the **AuditEntry** hash chain and external Ed25519 checkpoint valid.
