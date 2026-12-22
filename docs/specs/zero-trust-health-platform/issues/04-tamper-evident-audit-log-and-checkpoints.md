# 04: Tamper-evident AuditEntry hash chain and external Ed25519 checkpoints

**What to build:** Record every **HealthRecord** `READ`, `WRITE`, and `DENIED` access attempt (and provide the audit service for upcoming key-lifecycle and shred events) as an immutable, per-**Tenant** SHA-256 hash-chained **AuditEntry** anchored to an external Ed25519-signed checkpoint outside PostgreSQL. Allow **TenantAdmins** and **RecordHolders** (but not **TenantManagers**) to inspect and cryptographically verify the chain, and provide a `DEMO_MODE`-gated tamper simulation endpoint.

**Blocked by:** 02: Encrypted HealthRecord lifecycle, blind Employee lookup, and cross-Tenant isolation

**Status:** ready-for-agent

- [ ] Every **HealthRecord** `READ`, `WRITE` (create/version), and `DENIED` attempt (unauthorized **Role** or cross-**Tenant** access) appends an **AuditEntry** to the **Tenant**'s serialized SHA-256 hash chain with zero plaintext record content or **Employee** names.
- [ ] PostgreSQL prevents `UPDATE` and `DELETE` on `audit_entries` for `app_user`, and every committed **AuditEntry** updates an Ed25519-signed checkpoint persisted outside PostgreSQL.
- [ ] **TenantAdmin** and **RecordHolder** can fetch **AuditEntries** and run cryptographic verification confirming both internal hash-chain linkage and external Ed25519 checkpoint validity; **TenantManager** receives `403 Forbidden`.
- [ ] A `DEMO_MODE=true`-gated tamper simulation endpoint allows direct SQL modification of an **AuditEntry** (both single-row alteration and full-chain hash rewrite).
- [ ] Automated **Audit Tamper-Evidence Proof**: proves verification passes on an untampered chain, catches a single-row SQL edit at the exact broken sequence number, and catches a full-chain SQL hash rewrite via the external Ed25519 checkpoint mismatch.
