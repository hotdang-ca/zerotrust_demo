# 05: Two-step RecordHolder revocation and Vault Key epoch rotation

**What to build:** Implement cryptographic **RecordHolder** revocation under strict separation of duties: **TenantAdmin** immediately revokes a **Member**'s `RecordHolder` **Role**, deletes their wrapped Vault Key, sets `rotation_required`, and logs `KEY_REVOKE`; an active **RecordHolder** then rotates the **Tenant** Vault Key to epoch `v+1`, wraps it only for remaining **RecordHolders**, re-wraps all active per-record DEKs, clears `rotation_required`, and logs `KEY_ROTATE` (and ensure `KEY_GRANT` from role onboarding is also audited).

**Blocked by:** 03: Role management, custom Role display names, and separation-of-duties enforcement; 04: Tamper-evident AuditEntry hash chain and external Ed25519 checkpoints

**Status:** ready-for-agent

- [ ] **TenantAdmin** can revoke a **Member**'s `RecordHolder` **Role** (demoting or deactivating them), immediately removing their wrapped Vault Key, setting `rotation_required = true`, and recording a `KEY_REVOKE` **AuditEntry**.
- [ ] Granting a Vault Key to a new **RecordHolder** records a `KEY_GRANT` **AuditEntry**.
- [ ] An active **RecordHolder** can detect `rotation_required`, mint a new Vault Key epoch (`v+1`) client-side, wrap it for all remaining active **RecordHolders** plus the recovery slot, re-wrap all non-shredded per-record DEKs under `v+1`, commit atomically, clear `rotation_required`, and record a `KEY_ROTATE` **AuditEntry**.
- [ ] Automated **Revocation & Forward Secrecy Proof**: a revoked **RecordHolder** is immediately blocked by the API (`403` + `DENIED` **AuditEntry**), and even using a previously cached `v1` Vault Key against a raw SQL dump of newly written or re-wrapped **HealthRecords** fails decryption.
