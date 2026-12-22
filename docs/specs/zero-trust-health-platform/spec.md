# Zero-Trust Multi-Tenant Employee Health Platform Prototype

Status: ready-for-agent

## Problem Statement

Organizations storing sensitive employee mental-health data face three compounding risks with conventional SaaS platforms:

1. **Vendor-side breach exposure**: If the platform vendor's database or application servers are compromised, plaintext mental-health records—or even metadata revealing which **Employees** have records and how frequently—can be exfiltrated.
2. **Cross-tenant leakage**: In multi-tenant databases, a query bug, misconfiguration, or SQL-level breach can expose one **Tenant**'s records to another **Tenant**.
3. **Internal over-privileging and untrustworthy audits**: Without cryptographic separation of duties, IT or HR administrators (**TenantAdmins**) and standard managers (**TenantManagers**) can inspect or grant themselves access to mental-health records, and a compromised database can silently alter or erase audit trails.

As the platform vendor, we need a runnable proof-of-concept that mathematically eliminates vendor access to plaintext data, guarantees 100% cross-**Tenant** isolation, enforces strict **Role**-based cryptographic access with separation of duties, handles key loss without vendor escrow, and maintains a tamper-evident audit trail of all reads, writes, and security events.

## Solution

Build a runnable TypeScript (Node.js) + PostgreSQL zero-trust multi-tenant prototype consisting of a shared **Zero-Knowledge Client SDK**, a zero-knowledge **Backend HTTP API**, a **PostgreSQL** database with Row-Level Security (RLS), an external **Ed25519 Checkpoint Store**, a **CLI demo/seed runner**, an **automated adversarial test suite**, and a minimal **Zero-Trust Workbench Web UI** (React + Vite).

All symmetric encryption and decryption of **HealthRecords** execute strictly on the client using WebCrypto (AES-256-GCM envelope encryption). The vendor API and database only ever store ciphertext, wrapped keys, and opaque keyed-HMAC blind indexes. Access is enforced both logically (API RBAC + Postgres RLS) and cryptographically (per-**Tenant** epoch-versioned Vault Keys wrapped exclusively for **RecordHolders**), with **2-of-3 Custodian** Shamir's Secret Sharing for key recovery, two-step **Vault Key** rotation on **RecordHolder** revocation, append-only **HealthRecordVersions**, **CryptoShredding**, and a per-**Tenant** SHA-256 hash-chained **AuditEntry** log anchored to external signed checkpoints.

## User Stories

### Tenancy, Onboarding & Identity

1. As a **Tenant** onboarding to the platform, I want my **Tenant** workspace, initial **TenantAdmin**, initial **RecordHolder**, and 3 **Custodians** provisioned so that my organization's encryption keys are generated client-side without the vendor ever seeing them.
2. As a **Tenant** onboarding to the platform, I want 3 **RecoveryShares** (with a 2-of-3 reconstruction threshold) generated client-side and issued to my **Custodians** so that we can recover from total **RecordHolder** key loss without vendor escrow.
3. As a **Member**, I want to register and authenticate using a single password via client-side split password derivation so that the vendor authenticates my session without ever receiving my raw password or my decrypted private key.
4. As a **Member**, I want my personal asymmetric keypair generated on the client and my encrypted private key stored on the server so that I can log in from any client and unlock my keys locally.
5. As a **TenantAdmin**, I want to create and list **Members** within my **Tenant** and assign each **Member** a **Role** (`RecordHolder`, `TenantAdmin`, or `TenantManager`) so that I can manage workforce access.
6. As a **TenantAdmin**, I want to customize the display names of the three **Roles** within my **Tenant** (for example, renaming `RecordHolder` to "Clinical Counselor") so that the platform matches my organization's terminology without changing underlying security capabilities.
7. As a **TenantManager**, I want to view the list of **Members** in my **Tenant** so that I can see who belongs to my organization without ever seeing **HealthRecords** or **AuditEntries**.
8. As a **TenantAdmin**, I want to manage the **Employee** directory (create and list **Employees** with codes and names) so that **RecordHolders** can associate **HealthRecords** with specific **Employees**.

### HealthRecord Encryption, Versioning & Blind Lookup

9. As a **RecordHolder**, I want to create a new **HealthRecord** for an **Employee** where the payload is symmetrically encrypted client-side with a unique per-record Data Encryption Key (DEK) wrapped by my **Tenant**'s active Vault Key so that neither the vendor nor any other **Tenant** can read it.
10. As a **RecordHolder**, I want my client to compute a keyed HMAC blind index for the **Employee** using my **Tenant**'s **RecordHolder**-only Blind Index Key when storing a **HealthRecord** so that neither the vendor, **TenantAdmin**, nor **TenantManager** can tell which **Employees** have **HealthRecords** or how many records any **Employee** has.
11. As a **RecordHolder**, I want to search for all **HealthRecords** belonging to a specific **Employee** using the client-computed blind index so that I can retrieve and decrypt their history locally.
12. As a **RecordHolder**, I want to read and decrypt a **HealthRecord** and all of its **HealthRecordVersions** locally on the client so that I can review the **Employee**'s full clinical history.
13. As a **RecordHolder**, I want to edit a **HealthRecord** by appending a new immutable **HealthRecordVersion** encrypted with the record's DEK so that clinical history is never overwritten.
14. As a **RecordHolder**, I want to perform **CryptoShredding** on a specific **HealthRecord** by permanently destroying its wrapped DEK so that its stored ciphertext becomes mathematically unrecoverable.
15. As a **TenantAdmin** (or **Custodian** quorum), I want to perform **CryptoShredding** on an entire **Tenant** during offboarding by destroying all wrapped Vault Keys, wrapped DEKs, and **RecoveryShares** so that no **HealthRecord** belonging to that **Tenant** can ever be decrypted again.

### Role Enforcement, Separation of Duties & Key Lifecycle

16. As a **TenantAdmin**, I want to be cryptographically and logically prevented from reading, creating, versioning, or decrypting **HealthRecords** so that administrative compromise does not expose employee mental-health data.
17. As a **TenantManager**, I want to be cryptographically and logically prevented from reading, creating, versioning, or decrypting **HealthRecords** and from viewing **AuditEntries** so that non-authorized staff can never access sensitive data.
18. As a **RecordHolder**, I want to grant Vault Key access to a newly appointed **RecordHolder** by wrapping the active **Tenant** Vault Key (and Blind Index Key) with the new **Member**'s public key on the client so that the vendor never sees the unwrapped Vault Key.
19. As a **TenantAdmin**, I want to immediately revoke a **Member**'s `RecordHolder` **Role** (demoting or removing them), deleting their wrapped Vault Key on the server and flagging my **Tenant** as `rotation_required`, so that the revoked **Member** is locked out of the API immediately without me ever touching decryption keys.
20. As an active **RecordHolder**, I want to detect when my **Tenant** is flagged `rotation_required` and execute a Vault Key epoch rotation (generating a new Vault Key epoch, wrapping it only for currently authorized **RecordHolders**, and re-wrapping all active per-record DEKs under the new epoch) so that a revoked **RecordHolder** cannot decrypt new or re-wrapped **HealthRecords** even if they cached their previous Vault Key and obtained a database dump.
21. As a set of 2 **Custodians** (out of 3), I want to combine our **RecoveryShares** on the client to reconstruct our **Tenant**'s recovery secret, unwrap the Vault Key, rotate to a new Vault Key epoch, and wrap it for a newly designated **RecordHolder** so that our **Tenant** never permanently loses access even if all **RecordHolders** lose their credentials or depart.
22. As a single **Custodian** holding only 1 **RecoveryShare**, I want reconstruction to fail so that no individual **Custodian** can unilaterally access **HealthRecords**.

### Cross-Tenant Isolation & Vendor-Breach Resistance

23. As a **Tenant**, I want 100% assurance that a **Member** of another **Tenant** (even a `RecordHolder` in **Tenant B**) is blocked by API authorization and PostgreSQL RLS from fetching my **HealthRecords**, **Employees**, **Members**, or **AuditEntries**.
24. As a **Tenant**, I want 100% assurance that even if PostgreSQL RLS is bypassed or the entire database is dumped by an attacker, my **HealthRecord** ciphertexts, wrapped DEKs, and wrapped Vault Keys are mathematically unreadable by the vendor or any other **Tenant**.
25. As a **Tenant**, I want 100% assurance that a vendor inspecting raw database tables cannot see plaintext **HealthRecord** contents, cannot see raw **Member** passwords or private keys, and cannot correlate **HealthRecords** to **Employee** identities or counts.

### Tamper-Evident Auditing

26. As a **TenantAdmin** or **RecordHolder**, I want every **HealthRecord** `READ`, `WRITE` (create/version), and `SHRED` action to append an **AuditEntry** to my **Tenant**'s SHA-256 hash chain without recording any plaintext health data so that we have a complete access trail.
27. As a **TenantAdmin** or **RecordHolder**, I want every `KEY_GRANT`, `KEY_REVOKE`, `KEY_ROTATE`, `RECOVERY`, and `DENIED` access attempt (including unauthorized **Role** and cross-**Tenant** attempts) to append an **AuditEntry** to my **Tenant**'s hash chain so that security incidents and key-lifecycle changes are fully audited.
28. As a **TenantAdmin** or **RecordHolder**, I want every appended **AuditEntry** to update an external Ed25519-signed checkpoint outside PostgreSQL so that even an attacker with full SQL write access who rewrites an entire audit table cannot forge a valid audit history.
29. As a **TenantAdmin** or **RecordHolder**, I want to view my **Tenant**'s **AuditEntries** and run a cryptographic integrity verification check that validates both the internal SHA-256 hash chain and the external Ed25519 checkpoint signature so that any tampering is immediately surfaced.

### Interactive Demo & Adversarial Verification

30. As a product evaluator using the **Zero-Trust Workbench Web UI**, I want to switch between pre-seeded **Tenants** (e.g., Acme Corp and Globex Corp) and **Members** (`RecordHolder`, `TenantAdmin`, `TenantManager`) so that I can interactively test role boundaries and tenant isolation.
31. As a product evaluator using the **Zero-Trust Workbench Web UI**, I want a live **"What the Vendor DB Sees"** inspector showing raw PostgreSQL rows (ciphertext, IV/auth tag, wrapped DEKs, opaque blind indexes) alongside the decrypted client view so that zero-knowledge storage is visually obvious.
32. As a product evaluator using the **Zero-Trust Workbench Web UI**, I want to trigger **Role** renaming, **RecordHolder** revocation + Vault Key epoch rotation, **HealthRecord** **CryptoShredding**, and **2-of-3 Custodian** recovery directly from the UI so that the full key lifecycle can be demonstrated live.
33. As a product evaluator using the **Zero-Trust Workbench Web UI**, I want a **"Simulate DB Tampering"** action in the Audit Log Viewer that directly alters an **AuditEntry** in PostgreSQL (and optionally rewrites downstream hashes) so that I can watch the integrity verifier catch the breach immediately.
34. As an engineer running the CLI or automated test suite, I want a single command to seed demo data and run the full **adversarial test suite** proving every security guarantee automatically.

## Implementation Decisions

### Monorepo / Workspace Architecture

Build as a TypeScript workspace with four cohesive modules:

1. **Shared Zero-Knowledge Client SDK**: Pure TypeScript using standard WebCrypto (`globalThis.crypto.subtle` — works identically in Node.js and browsers). Encapsulates all cryptographic primitives, key-provider seam, split password derivation, envelope encryption, blind indexing, Shamir's Secret Sharing (2-of-3 over GF(256)), and typed HTTP API client methods.
2. **Backend HTTP API Server**: Node.js + TypeScript HTTP server (e.g., Fastify or Express) backed by PostgreSQL (`pg`) and the external Ed25519 Checkpoint Store. Zero plaintext handling; enforces JWT auth, Role capability checks, Postgres RLS session scoping, and append-only audit chaining.
3. **Minimal Web UI (Zero-Trust Workbench)**: React + Vite + TypeScript single-page app calling the Shared Zero-Knowledge Client SDK exclusively. No crypto logic or direct DB logic lives in UI components.
4. **CLI Seed & Adversarial Proof Suite**: Automated integration and adversarial test suite (Vitest) plus a seed/demo CLI script that populates two **Tenants** (Acme Corp and Globex Corp) with **Members**, **Employees**, **Custodians**, and sample **HealthRecords**.

### Cryptographic Design & Key-Provider Seam (ADR-0001, ADR-0004)

- **Key-Provider Interface Seam**: Define a clean `KeyWrappingProvider` interface in the Client SDK (`wrapVaultKey`, `unwrapVaultKey`) with a default `ClientAsymmetricKeyProvider` implementation (RSA-OAEP-256 / ECDH+HKDF). This keeps the door open to plug in a `TenantKmsKeyProvider` (HYOK) in the future without altering record encryption or API contracts.
- **Symmetric Encryption**: AES-256-GCM with fresh 96-bit random IVs per encryption operation, binding **Tenant** ID, **HealthRecord** ID, and version number as Additional Authenticated Data (AAD) so ciphertext cannot be transplanted across records, versions, or **Tenants**.
- **Tenant Vault Bundle**: Each **Tenant** has an epoch-versioned **Tenant Vault Bundle** containing:
  - `vaultKey` (256-bit AES-GCM key for wrapping per-record DEKs)
  - `blindIndexKey` (256-bit HMAC-SHA256 key for **Employee** blind indexes)
  - `epoch` (monotonic integer starting at `1`)
- **Envelope Hierarchy**:
  - Per-**HealthRecord** symmetric DEK (AES-256-GCM) encrypts all **HealthRecordVersions** of that record.
  - Each DEK is wrapped by the **Tenant**'s active `vaultKey` (recording `vault_key_epoch`).
  - Each **Tenant Vault Bundle** epoch is asymmetrically wrapped for each authorized **RecordHolder**'s public key, and also wrapped under a **Tenant Recovery Key** that is split into 3 **RecoveryShares** (threshold 2) via Shamir's Secret Sharing. The raw Recovery Key is discarded immediately after splitting.
- **Split Password Derivation**: Client derives a master secret from the **Member**'s password + per-**Member** salt using PBKDF2-SHA256 (or Argon2id), then derives two independent subkeys via HKDF:
  - `authKey`: sent to the server for password verification (hashed server-side with Argon2/scrypt) to obtain a short-lived JWT.
  - `privateKeyKek`: stays strictly on the client to decrypt the **Member**'s encrypted private key fetched from the server.
- **Blind Indexing (ADR-0002)**: Client computes `HMAC-SHA256(blindIndexKey, canonicalEmployeeId)` and sends the hex digest as `employee_blind_index` on **HealthRecord** creation and lookup. The server stores only the opaque digest.
- **Two-Step Revocation & Epoch Rotation (ADR-0004)**:
  - Step 1 (**TenantAdmin**): Calls revoke endpoint → server updates **Member**'s **Role** (or disables account), deletes their wrapped Vault Key rows, sets `tenants.rotation_required = true`, and logs `KEY_REVOKE`.
  - Step 2 (**RecordHolder** or **2-of-3 Custodian** quorum): Client unwraps current Vault Bundle, generates `vaultKey` for `epoch + 1` (keeping or rotating `blindIndexKey` cleanly—specifically rotating `vaultKey` to lock out revoked members from decrypting DEKs, and optionally re-keying `blindIndexKey` + re-indexing or documenting blind-index rotation scope), wraps the new Vault Bundle for all active **RecordHolders** + new/existing Recovery Key, re-wraps all non-shredded per-record DEKs under `epoch + 1`, submits atomically to the server, clears `rotation_required`, and logs `KEY_ROTATE`.
- **CryptoShredding**:
  - Per-record: deletes/nullifies `wrapped_dek` and marks `shredded_at` on the **HealthRecord** (ciphertext remains unreadable; audit trail remains intact) and logs `SHRED`.
  - Per-**Tenant**: deletes all wrapped Vault Keys, wrapped DEKs, and marks the **Tenant** shredded, logging `SHRED`.

### Database Schema & Multi-Tenant Isolation (ADR-0003)

- **PostgreSQL via Docker Compose**: Single database with two Postgres roles: a migration/admin role (used only for migrations and adversarial breach-simulation tests) and a non-superuser application role (`app_user`) subject to **Row-Level Security (RLS)**.
- **RLS Enforcement**: Every tenant-scoped table (`tenants`, `roles`, `members`, `employees`, `tenant_vault_keys`, `health_records`, `health_record_versions`, `audit_entries`) has `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` with policies checking `tenant_id = current_setting('app.current_tenant_id', true)::uuid`. Every authenticated API request runs inside a transaction setting `SET LOCAL app.current_tenant_id = ...`.
- **Core Tables**:
  - `tenants` (`id`, `name`, `current_vault_epoch`, `rotation_required`, `shredded_at`, `created_at`)
  - `roles` (`id`, `tenant_id`, `capability` enum [`RecordHolder`, `TenantAdmin`, `TenantManager`], `display_name`)
  - `members` (`id`, `tenant_id`, `email`, `auth_hash`, `kdf_salt`, `public_key`, `encrypted_private_key`, `role_id`, `active`, `created_at`)
  - `employees` (`id`, `tenant_id`, `employee_code`, `full_name`, `created_at`)
  - `tenant_vault_keys` (`id`, `tenant_id`, `epoch`, `member_id` nullable for recovery slot, `is_recovery_slot`, `wrapped_vault_bundle`, `created_at`)
  - `health_records` (`id`, `tenant_id`, `employee_blind_index`, `wrapped_dek`, `vault_key_epoch`, `shredded_at`, `created_at`)
  - `health_record_versions` (`id`, `tenant_id`, `health_record_id`, `version_number`, `ciphertext`, `iv`, `created_by_member_id`, `created_at`) — append-only (no `UPDATE` endpoint; DB trigger prevents updates/deletes on version rows).
  - `audit_entries` (`id`, `tenant_id`, `sequence_number`, `actor_member_id`, `actor_role_capability`, `action`, `target_type`, `target_id`, `outcome`, `prev_hash`, `entry_hash`, `created_at`) — DB trigger prevents `UPDATE` and `DELETE` for `app_user`.

### Tamper-Evident Audit Chain & External Checkpoints (ADR-0005)

- **Per-Tenant Hash Chain**: Each **AuditEntry** computes `entry_hash = SHA-256(canonicalJson({ tenant_id, sequence_number, actor_member_id, actor_role_capability, action, target_type, target_id, outcome, prev_hash, created_at }))` inside a serialized per-**Tenant** transaction lock. Never includes plaintext record content or **Employee** names.
- **External Ed25519 Checkpoint Store**: Whenever an **AuditEntry** is committed, the server signs `{ tenant_id, sequence_number, entry_hash, timestamp }` with an Ed25519 checkpoint signing key held outside Postgres and persists the latest signed checkpoint to an append-only local file outside the database.
- **Verification**: `GET /audit/verify` (accessible to **TenantAdmin** and **RecordHolder**) walks the entire **Tenant** chain, recomputes every `entry_hash`, verifies `prev_hash` linkage, verifies the external checkpoint Ed25519 signature, and confirms the database tip matches the external checkpoint—reporting the exact broken sequence number or checkpoint mismatch if tampered.
- **Demo Tampering Endpoint (Dev/Demo Mode Only)**: A clearly guarded demo-only endpoint (`POST /demo/tamper-audit`) allows the Web UI's "Simulate DB Tampering" button to execute a direct SQL modification using the admin connection (supporting both single-row tampering and full-chain rewrite tampering) so verification failure can be demonstrated live.

### Backend API Contracts

- **Auth & Onboarding**: `POST /onboarding/tenant`, `POST /auth/salt`, `POST /auth/login`
- **Roles, Members & Employees**: `GET /roles`, `PATCH /roles/:id` (`TenantAdmin` only), `GET /members`, `POST /members` (`TenantAdmin`), `PATCH /members/:id/role` (`TenantAdmin`), `GET /employees` (`TenantAdmin`, `RecordHolder`), `POST /employees` (`TenantAdmin`)
- **Keys & Recovery**: `GET /keys/vault` (`RecordHolder`), `POST /keys/grant` (`RecordHolder`), `POST /keys/rotate` (`RecordHolder` or `Custodian` recovery token), `GET /keys/recovery-slot`, `POST /keys/recover` (submits newly rotated epoch wrapped for a target **RecordHolder**)
- **HealthRecords**: `POST /health-records` (`RecordHolder`), `GET /health-records?blindIndex=...` (`RecordHolder`), `GET /health-records/:id` (`RecordHolder`, logs `READ`), `POST /health-records/:id/versions` (`RecordHolder`, logs `WRITE`), `POST /health-records/:id/shred` (`RecordHolder`, logs `SHRED`), `POST /tenant/shred` (`TenantAdmin`)
- **Auditing & Demo Inspector**: `GET /audit`, `GET /audit/verify` (`TenantAdmin`, `RecordHolder`), `GET /demo/vendor-db-view` (returns raw DB rows for the "What the Vendor DB Sees" panel—proving only ciphertext and blind indexes exist), `POST /demo/tamper-audit` (demo-only tamper simulation).
- **Denied Attempt Auditing**: Any 403 authorization failure (e.g., **TenantAdmin** or **TenantManager** attempting to read/write a **HealthRecord**, or cross-**Tenant** resource access attempt) logs a `DENIED` **AuditEntry** before returning `403 Forbidden`.

## Testing Decisions

### What Makes a Good Test

- Tests verify **external, observable security and functional behavior**, never internal helper functions or private state.
- Every test uses real cryptography (real WebCrypto AES-GCM, asymmetric wrapping, HMAC blind indexes, Shamir 2-of-3 recovery, SHA-256 hash chains, Ed25519 checkpoints) against a real PostgreSQL instance with RLS active—no mocked crypto and no mocked database.

### Testing Seams

1. **Primary Seam (Client SDK → Backend HTTP API → Real PostgreSQL + External Checkpoint Store)**:
   - Drives all functional user stories and adversarial security proofs through the shared **Zero-Knowledge Client SDK** and live HTTP API.
   - Uses a privileged raw-SQL connection _strictly_ to simulate attacker/vendor-breach scenarios:
     - **Vendor DB Breach Proof**: Dumps all Postgres tables and asserts zero occurrence of plaintext mental-health strings, raw passwords, raw private keys, or unblinded **Employee**-to-**HealthRecord** links.
     - **Cross-Tenant Isolation Proof**: Verifies Tenant B's `RecordHolder` is rejected by API/RLS, AND directly extracts Tenant A's raw ciphertext + wrapped DEK via raw SQL and proves Tenant B's Vault Key cannot decrypt it.
     - **Separation of Duties Proof**: Proves `TenantAdmin` and `TenantManager` receive `403` on all **HealthRecord** endpoints, generate `DENIED` **AuditEntries**, and hold no wrapped Vault Keys.
     - **Two-Step Revocation & Forward Secrecy Proof**: Revokes a `RecordHolder`, triggers Vault Key epoch rotation, and proves the revoked **Member** (even using a previously cached `v1` Vault Key against a raw DB dump of newly written/re-wrapped records) cannot decrypt them.
     - **2-of-3 Custodian Recovery Proof**: Proves 1 **RecoveryShare** fails, while any 2 of 3 **RecoveryShares** reconstruct the recovery key, rotate the Vault Key, and restore **HealthRecord** decryption for a new **RecordHolder**.
     - **CryptoShredding Proof**: Proves a shredded **HealthRecord** (and a shredded **Tenant**) cannot be decrypted even by an authorized **RecordHolder** with a valid Vault Key, while **AuditEntries** remain verifiable.
     - **Audit Tamper-Evidence Proof**: Proves both single-row SQL tampering and full-chain hash-rewrite SQL tampering are caught by `/audit/verify` via hash-chain and external Ed25519 checkpoint verification.
2. **UI Boundary (Zero-Trust Workbench Web UI)**:
   - Kept as a thin presentation layer delegating all crypto and API calls to the tested Client SDK; verified via TypeScript typechecking, production build, and interactive smoke verification.

### Prior Art

Greenfield repository — this test suite establishes the foundational integration and adversarial testing pattern for the codebase.

## Out of Scope

- **Tenant-hosted KMS (HYOK / Option B)**: Not implemented in this prototype, though the `KeyWrappingProvider` interface seam is explicitly designed so it can be added later (ADR-0001).
- **Employee self-access**: **Employees** do not log in or read/write their own **HealthRecords** in this prototype.
- **Full-text search or range queries over encrypted fields**: Only exact-match **Employee** lookup via keyed HMAC blind index is supported.
- **Production infrastructure hardening**: Hardware HSMs, multi-region replication, SSO/OIDC federation, rate limiting, and formal HIPAA/SOC2 legal compliance certifications are out of scope for the PoC.
- **Automated browser E2E test framework (Playwright/Cypress)**: The minimal Web UI is verified via typecheck, build, and manual/live demo smoke checks while all logic is proven at the Client SDK + API + Postgres seam.

## Further Notes

- All domain terminology strictly follows `GLOSSARY.md` (**Tenant**, **Employee**, **Member**, **Role**, **RecordHolder**, **TenantAdmin**, **TenantManager**, **HealthRecord**, **HealthRecordVersion**, **CryptoShredding**, **Custodian**, **RecoveryShare**, **AuditEntry**).
- Architectural choices are anchored in `docs/adr/0001` through `docs/adr/0005`.
- Because `demo/tamper-audit` and `demo/vendor-db-view` are specifically for live prototype evaluation, they should be gated behind an explicit `DEMO_MODE=true` environment flag so the boundary between production API surface and demo instrumentation is unmistakable.
