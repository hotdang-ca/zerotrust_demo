# Zero-Trust Multi-Tenant Employee Health Platform

A runnable TypeScript + PostgreSQL proof-of-concept demonstrating how a multi-tenant SaaS platform can store and audit sensitive employee mental-health records while **mathematically preventing the platform vendor from accessing plaintext data**.

All record encryption, decryption, key wrapping, blind indexing, and 2-of-3 Shamir secret reconstruction run strictly on the client using standard WebCrypto (`crypto.subtle`). The backend API and PostgreSQL database only ever see ciphertext, IVs, wrapped keys, and opaque HMAC blind indexes.

## Core Security Guarantees

- **Zero-Knowledge Storage**: Per-`HealthRecord` AES-256-GCM Data Encryption Keys (DEKs) encrypt append-only immutable `HealthRecordVersions` with tenant/record/version AAD binding. The vendor never receives raw passwords, decrypted private keys, unwrapped Vault Keys, or plaintext records.
- **Blind Employee Indexing**: `RecordHolders` compute keyed `HMAC-SHA256` digests client-side (`employee_blind_index`) so neither the vendor, `TenantAdmin`, nor `TenantManager` can see which `Employees` have `HealthRecords` or how many records exist.
- **Defense-in-Depth Multi-Tenant Isolation**: Enforced both logically (JWT + PostgreSQL Row-Level Security with `FORCE ROW LEVEL SECURITY` under non-superuser `app_user`) and cryptographically (per-`Tenant` epoch-versioned Vault Keys).
- **Separation of Duties**: Three fixed `Role` capabilities (`RecordHolder`, `TenantAdmin`, `TenantManager`) with customizable per-`Tenant` display names. `TenantAdmin` manages `Members`, `Roles`, and `Employees` without ever holding decryption keys; `TenantManager` can list `Members` only. Every `403 Forbidden` attempt logs a `DENIED` `AuditEntry`.
- **Two-Step Revocation & Forward Secrecy**: `TenantAdmin` revokes a `RecordHolder` immediately (deleting their wrapped Vault Key, flagging `rotation_required`, and logging `KEY_REVOKE`); an active `RecordHolder` then rotates the Vault Key to epoch `v+1` and re-wraps all active DEKs (`KEY_ROTATE`), locking out even a revoked member who cached their prior Vault Key.
- **2-of-3 Custodian Shamir Recovery**: Onboarding and key rotation split a 256-bit recovery key into 3 `RecoveryShares` over GF(256) (threshold 2). Any 2 `Custodians` can reconstruct the recovery key client-side to rotate the Vault Key for a newly designated `RecordHolder` (`RECOVERY`), even if all prior `RecordHolders` are lost or revoked.
- **Irreversible CryptoShredding**: `RecordHolders` can shred individual `HealthRecords` (destroying `wrapped_dek`, marking `shredded_at`, logging `SHRED`), and `TenantAdmins` can shred an entire offboarding `Tenant` (destroying all wrapped Vault Keys, the recovery slot, and all wrapped DEKs) while keeping `AuditEntries` intact and verifiable.
- **Tamper-Evident Audit Chain + External Ed25519 Checkpoints**: Every security-relevant action appends to a per-`Tenant` SHA-256 hash chain (`audit_entries` is protected by immutability triggers for `app_user`) and updates an Ed25519-signed checkpoint stored outside PostgreSQL.

## Workspace Layout

| Path              | Description                                                                                                                                                                                                                          |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `packages/sdk`    | Shared Zero-Knowledge Client SDK (WebCrypto AES-256-GCM, RSA-OAEP `KeyWrappingProvider` seam, PBKDF2/HKDF split password derivation, HMAC blind indexing, 2-of-3 Shamir SSS, typed HTTP client). Works in both Node.js and browsers. |
| `packages/server` | Fastify HTTP API, PostgreSQL migrations & RLS transaction helpers, Ed25519 external checkpoint store, `DEMO_MODE=true` inspector/tamper endpoints, and the demo seed CLI.                                                            |
| `packages/web`    | Minimal React + Vite **Zero-Trust Workbench** UI delegating all cryptography and API calls to `@zerotrust/sdk`.                                                                                                                      |
| `packages/tests`  | Automated Vitest integration & adversarial security proof suite running against live HTTP + real PostgreSQL with RLS.                                                                                                                |
| `GLOSSARY.md`     | Canonical domain vocabulary (`Tenant`, `Employee`, `Member`, `Role`, `RecordHolder`, `TenantAdmin`, `TenantManager`, `HealthRecord`, `HealthRecordVersion`, `CryptoShredding`, `Custodian`, `RecoveryShare`, `AuditEntry`).          |
| `docs/adr/`       | Architecture Decision Records (`0001`–`0005`).                                                                                                                                                                                       |

## Quick Start

### Prerequisites

- Node.js 22+
- Docker (for PostgreSQL 16 via `docker-compose.yml`)

### 1. Install dependencies and start PostgreSQL

```bash
npm install
npm run db:up
```

PostgreSQL starts on `localhost:5433` and applies migrations in `packages/server/src/db/migrations/`.

### 2. Seed demo data (Acme Corp & Globex Corp)

```bash
npm run seed
```

This runs migrations, populates **Acme Corp** and **Globex Corp** through the real Zero-Knowledge SDK, writes `packages/web/public/demo-seed.json` for one-click switching in the UI, and prints credentials plus all 3 **Custodian** `RecoveryShares` per `Tenant`:

| Tenant      | Role Capability | Email                   | Password               |
| ----------- | --------------- | ----------------------- | ---------------------- |
| Acme Corp   | `RecordHolder`  | `counselor@acme.test`   | `AcmeCounselor!2026`   |
| Acme Corp   | `TenantAdmin`   | `admin@acme.test`       | `AcmeAdmin!2026`       |
| Acme Corp   | `TenantManager` | `manager@acme.test`     | `AcmeManager!2026`     |
| Globex Corp | `RecordHolder`  | `counselor@globex.test` | `GlobexCounselor!2026` |
| Globex Corp | `TenantAdmin`   | `admin@globex.test`     | `GlobexAdmin!2026`     |
| Globex Corp | `TenantManager` | `manager@globex.test`   | `GlobexManager!2026`   |

### 3. Run the API server and Zero-Trust Workbench UI

In two terminals:

```bash
# Terminal 1: Backend API on http://127.0.0.1:3001 (with DEMO_MODE=true)
npm run dev:api

# Terminal 2: Zero-Trust Workbench Web UI on http://localhost:5173
npm run dev:web
```

Open `http://localhost:5173` to explore the Workbench.

## Automated Testing & Adversarial Proof Suite

Run everything (formatting, TypeScript typechecking across all workspaces, Vite production build, and the full 26-test integration & adversarial proof suite) in a single command:

```bash
npm run check
```

Or run just the test suite (requires `npm run db:up`):

```bash
npm test
```

Every test executes real WebCrypto operations against the live Fastify HTTP API, real PostgreSQL with `FORCE ROW LEVEL SECURITY`, and a real external Ed25519 checkpoint store—no mocked crypto or mocked database policies. Privileged raw SQL (`adminPool`) is used strictly to simulate vendor breaches, RLS bypasses, and SQL audit tampering.

### Test Suites & Security Proofs

| Test File                                                   | What It Proves                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ticket-01-onboarding-auth-rls.test.ts`                     | Client-side Tenant onboarding, split-password auth (`authKey` vs `privateKeyKek`), 2-of-3 `RecoveryShare` generation, and PostgreSQL RLS isolation under `app_user` (with and without `app.current_tenant_id`).                                                                                                                                                                                                                                                      |
| `ticket-02-health-records-and-isolation.test.ts`            | **Vendor DB Breach Proof** (raw SQL dump asserts zero plaintext notes, passwords, private keys, unwrapped keys, or unblinded `Employee` links), append-only `HealthRecordVersion` immutability triggers, blind `Employee` lookup, and **Cross-Tenant Isolation Proof** (Tenant B blocked by API/RLS and mathematically unable to decrypt Tenant A ciphertext or wrapped DEKs).                                                                                       |
| `ticket-03-roles-and-separation-of-duties.test.ts`          | Custom `Role` display names without altering capabilities, `Member` provisioning, **Separation of Duties Proof** (`TenantAdmin` and `TenantManager` receive `403` on vault/record endpoints and hold zero wrapped Vault Keys), and client-side Vault Key granting between `RecordHolders`.                                                                                                                                                                           |
| `ticket-04-audit-log-and-checkpoints.test.ts`               | Per-`Tenant` SHA-256 hash chaining (`READ`, `WRITE`, `DENIED`) with zero plaintext leakage, `audit_entries` DB immutability triggers, external Ed25519 checkpoint persistence across restarts, and **Audit Tamper-Evidence Proof** catching both single-row SQL edits and full-chain hash rewrites.                                                                                                                                                                  |
| `ticket-05-revocation-and-vault-key-rotation.test.ts`       | Two-step `RecordHolder` revocation (demotion and deactivation), immediate `403` + `DENIED` on already-issued JWTs, `KEY_GRANT` / `KEY_REVOKE` / `KEY_ROTATE` auditing, and **Revocation & Forward Secrecy Proof** (revoked member with a cached `v1` Vault Key cannot unwrap re-wrapped or newly written `v2` DEKs from a raw SQL dump).                                                                                                                             |
| `ticket-06-custodian-recovery-and-crypto-shredding.test.ts` | **Custodian Recovery Proof** (1 share fails, duplicate share fails, all three 2-of-3 pairs reconstruct identically and restore full `HealthRecord` decryption for a brand-new `RecordHolder` after all prior `RecordHolders` are revoked, logging `RECOVERY`), per-`HealthRecord` `CryptoShredding`, and full-`Tenant` `CryptoShredding` (destroying all Vault Keys, recovery slot, and DEKs while keeping `AuditEntries` verifiable and other `Tenants` untouched). |
| `ticket-07-workbench-and-seed.test.ts`                      | Demo seed CLI manifest generation and decryption verification, plus `DEMO_MODE=true`-gated `GET /demo/vendor-db-view` (returns `404` when `DEMO_MODE=false`, `403` + `DENIED` for `TenantManager`, and tenant-scoped raw ciphertext/IV/wrapped DEKs/blind indexes for `RecordHolder` and `TenantAdmin`).                                                                                                                                                             |

## Interactive Workbench Walkthrough Scenarios

Once `npm run seed`, `npm run dev:api`, and `npm run dev:web` are running, try these live demonstrations in the browser:

1. **Zero-Knowledge Storage ("What the Vendor DB Sees")**:
   Sign in as `counselor@acme.test`, select an `Employee`, click **Blind-Index Lookup & Decrypt**, create a new `HealthRecord` or append a `HealthRecordVersion`, and compare the decrypted text on the left with the raw PostgreSQL `ciphertext`, `iv`, `wrapped_dek`, and 64-hex `employee_blind_index` on the right.
2. **Separation of Duties**:
   Switch to `admin@acme.test` or `manager@acme.test` in the **Tenant & Member Switcher**. Attempt a `HealthRecord` lookup or inspect the **Tamper-Evident Audit Log** tab to see `403 Forbidden` enforcement and the resulting `DENIED` `AuditEntries`.
3. **Role Customization & Two-Step Revocation**:
   As `admin@acme.test` in **Role & Key Management**, rename `RecordHolder` (e.g., to `"Clinical Counselor"`), provision a second `RecordHolder`, switch to `counselor@acme.test` to **Grant Vault Key**, switch back to `admin@acme.test` to **Revoke (Demote)** one `RecordHolder` (flagging `Rotation Required`), and switch to the remaining `RecordHolder` to **Rotate Tenant Vault Key** to epoch `v2`.
4. **2-of-3 Custodian Recovery**:
   In **Role & Key Management**, leave **Custodian Share B** blank and click **Reconstruct & Recover Vault Key** to observe 1-share failure. Then click **Use Shares 1 & 3** (or any 2-of-3 pair) and recover for an active `RecordHolder` to rotate to a new epoch and restore decryption.
5. **Per-Record & Full-Tenant CryptoShredding**:
   Click **Crypto-Shred** on a `HealthRecord` (as `RecordHolder`) or **Crypto-Shred Entire Tenant** (as `TenantAdmin`), watch `wrapped_dek` become `NULL` and `tenant_vault_keys` empty in **What the Vendor DB Sees**, and confirm the **Tamper-Evident Audit Log** still verifies cleanly with the `SHRED` entry.
6. **Audit Chain Tamper Simulation**:
   In **Tamper-Evident Audit Log**, click **Verify Chain & Checkpoint** (passes green), then click **Simulate DB Tampering** in either `single-row` mode (breaks the SHA-256 hash chain) or `full-chain-rewrite` mode (rewrites every downstream hash in SQL, immediately caught by the external Ed25519 checkpoint signature).
