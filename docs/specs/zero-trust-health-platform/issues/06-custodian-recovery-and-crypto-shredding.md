# 06: 2-of-3 Custodian Shamir recovery and per-record / per-Tenant CryptoShredding

**What to build:** Enable **Tenants** to recover from total **RecordHolder** key loss via client-side **2-of-3 Custodian** Shamir **RecoveryShare** reconstruction (rotating to a new Vault Key epoch for a newly designated **RecordHolder** and logging `RECOVERY`), and enable irreversible **CryptoShredding** for both individual **HealthRecords** and entire offboarding **Tenants** (logging `SHRED`).

**Blocked by:** 04: Tamper-evident AuditEntry hash chain and external Ed25519 checkpoints; 05: Two-step RecordHolder revocation and Vault Key epoch rotation

**Status:** ready-for-agent

- [ ] Submitting any 2 of the 3 **Custodian** **RecoveryShares** on the client reconstructs the recovery key, unwraps the **Tenant**'s recovery slot, rotates to a new Vault Key epoch, wraps it for a target **RecordHolder**, re-wraps active DEKs, and records a `RECOVERY` **AuditEntry**.
- [ ] Automated **Custodian Recovery Proof**: proves that 1 **RecoveryShare** alone fails reconstruction, while any 2 of 3 **RecoveryShares** restore full **HealthRecord** decryption for a brand-new **RecordHolder** even when all prior **RecordHolders** are revoked or lost.
- [ ] **RecordHolder** can trigger per-**HealthRecord** **CryptoShredding** (destroying `wrapped_dek`, marking `shredded_at`, logging `SHRED`); the record can no longer be decrypted even with a valid Vault Key, while its **AuditEntries** remain intact and verifiable.
- [ ] **TenantAdmin** can trigger full-**Tenant** **CryptoShredding** (destroying all wrapped Vault Keys and wrapped DEKs, marking the **Tenant** shredded, logging `SHRED`), rendering every **HealthRecord** in that **Tenant** permanently unreadable while keeping **AuditEntries** verifiable.
