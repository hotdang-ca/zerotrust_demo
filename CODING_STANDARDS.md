# Coding Standards

Judgement-call standards enforced during code review. Mechanical formatting, lint, and type rules belong in the linter and TypeScript compiler.

## Server Architecture

- **Route modularity**: Place each HTTP domain (e.g., `onboarding`, `auth`, `keys`, `health-records`, `tenant`) in its own `packages/server/src/routes/<domain>.ts` module. Keep `packages/server/src/app.ts` limited to plugin registration, error handling, and route wiring.
- **Tenant RLS boundary**: Run all tenant-scoped production queries through `withTenantTransaction(appPool, tenantId, ...)`. Reserve `adminPool` strictly for migrations, test teardown, and explicit breach or tamper simulations.
- **Audited transactions**: Run tenant transactions that append an `AuditEntry` through `auditService.withAuditedTenantTransaction(tenantId, ...)` so post-commit external checkpointing happens automatically once the transaction commits.
- **Audit every 403 rejection**: Every route handler returning `403 Forbidden` must record a `DENIED` `AuditEntry` via `auditService.recordDenied(...)` before replying.
- **External state persistence**: Any cryptographic key or state stored outside PostgreSQL (such as the Ed25519 checkpoint signing key) must persist across process restarts (load-or-create on disk or via environment), never ephemeral in-memory only.

## Client SDK Cryptography

- **Primitive separation**: Keep symmetric, asymmetric, KDF, Shamir, blind-index, and key-wrapping logic in separate modules under `packages/sdk/src/crypto/`.
- **Transport-agnostic key seam (ADR-0001)**: Keep `KeyWrappingProvider` typed with provider-specific target and credential parameters so future Tenant-KMS (HYOK) providers integrate without dummy asymmetric arguments.
- **Domain types**: Model domain concepts from `GLOSSARY.md` (such as `RoleCapability` and `RecoveryShare`) as named types rather than raw strings repeated across call sites.

## Adversarial & Integration Tests

- **Exhaustive breach assertions**: Every vendor-breach test inspects raw PostgreSQL rows for all in-scope secret classes (raw passwords, decrypted private keys, unwrapped keys, plaintext `HealthRecord` content, unblinded `Employee` links, and KMS / Tenant IdP credentials and tokens).
- **Real seams**: Exercise the shared Client SDK against the live HTTP API and real PostgreSQL with RLS enabled; avoid mocking cryptography or database policies.
