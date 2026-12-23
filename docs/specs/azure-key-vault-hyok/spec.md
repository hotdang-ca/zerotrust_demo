# Azure Key Vault HYOK (TenantKmsKeyProvider & KeyAccessService)

Status: ready-for-agent

## Problem Statement

Enterprise and Canadian public-sector health organizations (such as provincial health authorities, federal health departments, and major regulated employers) often operate under strict sovereignty, compliance, and Protected B cloud guardrails that require **Hold Your Own Key (HYOK)** control over sensitive employee mental-health data:

1. **Independent revocation and kill-switch**: Security teams want the ability to disable or destroy their **TenantMasterKey** inside their own Azure Key Vault (in Canadian regions such as `canadacentral`) and immediately block all decryption of **HealthRecords** without relying on the platform vendor or waiting for another **RecordHolder** to rotate keys.
2. **Split-trust identity boundary**: Even if the platform vendor's authentication system or JWT signing key is compromised, the vendor must not be able to forge a request to unwrap the **Tenant**'s Vault Key.
3. **Zero-friction onboarding for new RecordHolders**: In large clinical organizations with high staff turnover, provisioning a new **RecordHolder** should not require an existing **RecordHolder** to be online to asymmetrically re-wrap keys—access should be governed by the **Tenant**'s own identity provider and **KeyAccessService** policy.
4. **Coexistence with zero-infrastructure Tenants**: Smaller organizations (such as community mental-health branches) still need the existing zero-infrastructure `client-asymmetric` + 2-of-3 **Custodian** **RecoveryShare** mode without being forced to operate Azure infrastructure.

## Solution

Extend the Zero-Trust Multi-Tenant Employee Health Platform with an optional **`tenant-kms` (HYOK)** key-wrapping mode chosen at **Tenant** onboarding, anchored in ADR-0006:

- Add a standalone **KeyAccessService** workspace representing the **Tenant**-operated key boundary (outside the vendor API server), supporting both a deterministic **Local KMS Backend** (for offline CI and automated proofs) and a real **Azure Key Vault Backend** (Standard-tier RSA `RSA-OAEP-256` hybrid wrapping).
- Add a **`TenantKmsKeyProvider`** to the shared Zero-Knowledge Client SDK that calls the **Tenant**'s **KeyAccessService** directly from the client using an independent **Tenant**-issued IdP token (completely separate from the vendor's JWT secret, with an optional Microsoft Entra ID JWKS verifier seam).
- Extend the vendor backend API and PostgreSQL schema to support `tenant-kms` **Tenants** storing a single tenant-wide KMS-wrapped Vault Key slot per epoch (omitting **Custodian** **RecoveryShares** so the **TenantMasterKey** is an absolute, unbypassable kill-switch), while keeping `client-asymmetric` **Tenants** 100% unchanged and ensuring the vendor server never holds Azure credentials or contacts Azure Key Vault.
- Seed a third demo **Tenant** (**Maple Health Authority**) in `tenant-kms` mode, add a live HYOK status indicator and **TenantMasterKey** kill-switch toggle to the **Zero-Trust Workbench Web UI**, and provide an env-gated live Azure Key Vault proof test plus an interactive setup wizard for provisioning Azure Key Vault in `canadacentral`.

## User Stories

### Tenant Onboarding & Mode Selection

1. As a **Tenant** onboarding to the platform, I want to choose `tenant-kms` (HYOK) mode instead of `client-asymmetric` mode at onboarding so that my **Tenant** Vault Key is wrapped under my own **TenantMasterKey** in Azure Key Vault.
2. As a **Tenant** onboarding in `tenant-kms` mode, I want my client to generate the initial **Tenant** Vault Bundle locally and wrap it directly via my **KeyAccessService** so that the vendor never sees the unwrapped Vault Key or my Azure credentials.
3. As a **Tenant** onboarding in `tenant-kms` mode, I want **Custodian** **RecoveryShares** to be omitted so that disabling or destroying my **TenantMasterKey** in Azure Key Vault is an absolute, unbypassable kill-switch.
4. As a **Tenant** onboarding in `client-asymmetric` mode, I want my existing onboarding, 2-of-3 **Custodian** **RecoveryShare**, and per-**RecordHolder** asymmetric key-wrapping behavior to continue working identically with zero breaking changes.
5. As a **TenantAdmin** of a `tenant-kms` **Tenant**, I want the **Tenant**'s key-wrapping mode and **KeyAccessService** endpoint metadata recorded on my **Tenant** profile so that authorized clients know where to unwrap the Vault Key.

### Split-Trust Identity & KeyAccessService Policy

6. As a **Tenant** security officer, I want my **KeyAccessService** to validate an independent **Tenant**-issued IdP JWT (signed by my **Tenant**'s own signing key or Microsoft Entra ID JWKS) rather than the vendor's JWT so that a compromised vendor cannot forge an unwrap request.
7. As a **Tenant** security officer, I want **KeyAccessService** to reject any request authenticated only with a vendor JWT, an expired token, an invalid signature, or a non-`RecordHolder` claim with `403 Forbidden` so that administrative or unauthorized actors can never unwrap the Vault Key.
8. As a **Tenant** security officer, I want **KeyAccessService** to maintain an independent member revocation / deny list so that revoking a **Member** at the **Tenant** boundary immediately blocks unwrap calls regardless of vendor API state.
9. As a **RecordHolder** in a `tenant-kms` **Tenant**, I want my client to authenticate to both the vendor API (for ciphertext and RBAC) and my **KeyAccessService** (for Vault Key unwrapping) seamlessly via the shared Client SDK.
10. As a **TenantAdmin** or **TenantManager** in a `tenant-kms` **Tenant**, I want to be blocked by both the vendor API (`403` + `DENIED` **AuditEntry**) and **KeyAccessService** from fetching or unwrapping the Vault Key so that separation of duties holds across both trust boundaries.

### HealthRecord Lifecycle & Zero-Friction RecordHolder Provisioning

11. As a **TenantAdmin** of a `tenant-kms` **Tenant**, I want to provision a new **RecordHolder** **Member** who can immediately unwrap the active tenant-wide KMS Vault Key slot via **KeyAccessService** without needing an existing **RecordHolder** online to grant a personal wrapped key.
12. As a **RecordHolder** in a `tenant-kms` **Tenant**, I want to create encrypted **HealthRecords**, compute keyed HMAC blind indexes for **Employees**, search by blind index, decrypt **HealthRecordVersions**, append immutable **HealthRecordVersions**, and perform per-**HealthRecord** **CryptoShredding** using the exact same envelope encryption and API contracts as `client-asymmetric` **Tenants**.
13. As a **Tenant** in `tenant-kms` mode, I want complete cross-**Tenant** isolation (API RBAC, PostgreSQL RLS, and distinct **TenantMasterKeys** / Vault Keys) so that neither another `tenant-kms` **Tenant** nor a `client-asymmetric` **Tenant** can access or decrypt my **HealthRecords**.

### Instant HYOK Kill-Switch, Forward-Secrecy Rotation & CryptoShredding

14. As a **Tenant** security officer, I want to disable my **TenantMasterKey** (in Azure Key Vault or via **KeyAccessService**) and immediately block all **RecordHolders** from unwrapping the Vault Key without touching the vendor database.
15. As a **Tenant** security officer, I want re-enabling my **TenantMasterKey** (when disabled rather than destroyed) to immediately restore **HealthRecord** decryption for authorized **RecordHolders**.
16. As an active **RecordHolder** in a `tenant-kms` **Tenant**, I want to execute a Vault Key epoch rotation (generating epoch `v+1`, wrapping it via **KeyAccessService** under the **TenantMasterKey**, and re-wrapping all non-shredded per-record DEKs under `v+1`) so that a revoked **RecordHolder** who cached a prior `v1` Vault Bundle in memory cannot decrypt re-wrapped or newly written **HealthRecords** (`KEY_ROTATE` **AuditEntry**).
17. As a **TenantAdmin** in a `tenant-kms` **Tenant**, I want to trigger full-**Tenant** **CryptoShredding** to destroy all vendor-stored wrapped Vault Keys and wrapped DEKs while logging `SHRED` and keeping **AuditEntries** verifiable, without the vendor server ever contacting Azure Key Vault.
18. As a **Tenant** security officer, I want destroying or disabling my **TenantMasterKey** on the **Tenant** side to independently render all vendor-stored Vault Bundles and **HealthRecords** unreadable even if the vendor database is completely dumped.

### Real Azure Key Vault Integration & Live Proof

19. As an engineer evaluating real cloud HYOK, I want **KeyAccessService** to support an **Azure Key Vault Backend** using Standard-tier RSA (`RSA-OAEP-256`) hybrid wrapping so that live cloud testing runs in `canadacentral` at minimal cost (~$0.00/mo on Standard tier).
20. As an engineer setting up a real Azure Key Vault test environment, I want an interactive setup wizard or step-by-step guide that walks me through creating the Resource Group, Key Vault (`canadacentral`), Standard RSA key, and least-privilege Service Principal (`Key Vault Crypto User`) without exposing secrets in git.
21. As an engineer running CI or local tests, I want the full HYOK, split-trust, kill-switch, and forward-secrecy proof suite to run fast and offline against the **Local KMS Backend** in `npm test`, while an env-gated command (`npm run test:azure-kms`) runs the exact same proof suite against my real Azure Key Vault.

### Zero-Trust Workbench Demo & Seeding

22. As a product evaluator running the demo seed CLI, I want a third pre-seeded **Tenant** (**Maple Health Authority**) provisioned in `tenant-kms` (HYOK) mode alongside Acme Corp and Globex Corp so that I can compare `client-asymmetric` and `tenant-kms` side by side.
23. As a product evaluator using the **Zero-Trust Workbench Web UI**, I want the **Tenant & Member Switcher** and **Role & Key Management Panel** to display whether the active **Tenant** uses `client-asymmetric` (Shamir) or `tenant-kms` (HYOK via **KeyAccessService**).
24. As a product evaluator using the **Zero-Trust Workbench Web UI** on a `tenant-kms` **Tenant**, I want a live **"Toggle TenantMasterKey Kill-Switch"** control so that I can disable the key, watch **HealthRecord** decryption immediately fail, re-enable it, and watch decryption immediately recover.

## Implementation Decisions

### Monorepo & Module Boundaries

- **New Standalone Workspace (`KeyAccessService`)**: Add a dedicated HTTP service package representing the **Tenant**-operated **KeyAccessService** completely outside the vendor API server. The vendor API server never imports Azure SDKs, never holds Azure credentials, and never makes outbound calls to **KeyAccessService** or Azure Key Vault.
- **Pluggable KMS Backend Seam inside `KeyAccessService`**: Define a clean `KmsBackend` interface (`wrapKey`, `unwrapKey`, `getKeyStatus`, `setKeyEnabled`) with two implementations:
  - **Local KMS Backend**: In-memory RSA-OAEP-256 keypair per key URI with instant enable/disable kill-switch state, used by default in automated tests and local demo mode.
  - **Azure Key Vault Backend**: Uses the official Azure Key Vault Keys and Azure Identity SDKs against a Standard-tier RSA-2048/4096 **TenantMasterKey** (`RSA-OAEP-256` `wrapKey` / `unwrapKey`). Hybrid wrapping encrypts the `TenantVaultBundle` JSON with a fresh 32-byte AES-256-GCM key and wraps only that 32-byte key with the **TenantMasterKey**. Key status and disable/enable kill-switch map to Azure Key Vault key properties (`enabled: true | false`).

### Split-Trust Authentication in `KeyAccessService`

- **Independent Tenant IdP Verification**: **KeyAccessService** validates a bearer token from a **Tenant**-owned identity boundary—never the vendor's JWT secret. It supports two verifier modes behind a `TenantTokenVerifier` interface:
  - **Local Tenant IdP HS256/EdDSA Verifier**: Verifies JWTs signed with a **Tenant**-owned secret completely distinct from the vendor API's JWT secret (used in automated proofs and local demo).
  - **Entra ID OIDC / JWKS Verifier Seam**: Verifies RS256 JWTs against a configured Microsoft Entra ID issuer and JWKS endpoint (checking audience, tenant ID, and role/group claims) for live enterprise IdP integration.
- **Policy Enforcement**: **KeyAccessService** checks that the verified **Tenant** IdP token matches the requested `tenantId`, carries the `RecordHolder` entitlement, is not on the **KeyAccessService** member revocation list, and that the target **TenantMasterKey** is enabled before performing `wrap` or `unwrap`.

### KeyAccessService HTTP API Contract

- `GET /health` — Health and active backend kind (`local` or `azure-key-vault`).
- `POST /v1/wrap` — Authenticated with **Tenant** IdP token; wraps a `TenantVaultBundle` under the configured **TenantMasterKey** URI and returns an opaque wrapped envelope (`alg: 'AZURE-KV-RSA-OAEP-256+AES-256-GCM'` or `'LOCAL-KMS-RSA-OAEP-256+AES-256-GCM'`).
- `POST /v1/unwrap` — Authenticated with **Tenant** IdP token; verifies policy + key enabled status and unwraps the envelope back to `TenantVaultBundle`.
- `GET /v1/keys/status` — Returns whether the **TenantMasterKey** is enabled or disabled.
- `POST /v1/policy/kill-switch` — Demo/admin endpoint (authenticated with **Tenant** security-admin IdP token) to disable or re-enable the **TenantMasterKey** for live kill-switch demonstrations and proofs.
- `POST /v1/policy/revoke-member` — Revokes a **Member** inside **KeyAccessService** so subsequent unwrap calls are rejected immediately with `403`.

### Client SDK (`TenantKmsKeyProvider` & Provider-Agnostic Client)

- **Implement `TenantKmsKeyProvider`**: Implements the existing `KeyWrappingProvider` interface with `kind = 'tenant-kms'`, taking `KmsWrapTarget` (`kmsEndpoint`, `keyUri`, `tenantId`, `tenantIdpToken`) and `KmsUnwrapCredentials` (`kmsEndpoint`, `tenantId`, `tenantIdpToken`).
- **Provider-Agnostic `ZeroTrustClient` Seam**: Generalize `ZeroTrustClient` so onboarding, Vault Bundle fetching/unwrapping, and Vault Key rotation dispatch cleanly based on the **Tenant**'s `keyProviderKind` (`'client-asymmetric'` vs `'tenant-kms'`):
  - In `client-asymmetric` mode: unchanged behavior (personal RSA keypair + 2-of-3 **Custodian** **RecoveryShares**).
  - In `tenant-kms` mode: client holds a **Tenant** IdP token provider / credential alongside the vendor session, wraps/unwraps through `TenantKmsKeyProvider` against the **Tenant**'s `kmsEndpoint`, skips **Custodian** **RecoveryShare** generation, and skips per-**RecordHolder** asymmetric re-wrapping on rotation (submitting a single new KMS-wrapped Vault Bundle slot for epoch `v+1`).

### Database Schema & Vendor API Changes

- **Additive Migration**:
  - Extend `tenants` with `key_provider_kind` (`'client-asymmetric' | 'tenant-kms'`, default `'client-asymmetric'`), `kms_endpoint` (nullable text), and `kms_key_uri` (nullable text).
  - Extend `tenant_vault_keys` with `is_kms_slot` (boolean, default `false`), updating the slot check constraint so exactly one of three mutually exclusive slot types holds: per-member asymmetric (`member_id IS NOT NULL`, `is_recovery_slot = false`, `is_kms_slot = false`), Custodian recovery (`member_id IS NULL`, `is_recovery_slot = true`, `is_kms_slot = false`), or tenant-wide KMS (`member_id IS NULL`, `is_recovery_slot = false`, `is_kms_slot = true`).
- **Vendor API Adjustments**:
  - `POST /onboarding/tenant`: Accepts optional `keyProviderKind` (`'client-asymmetric'` default, or `'tenant-kms'`). When `'tenant-kms'`, requires `kmsEndpoint`, `kmsKeyUri`, and `kmsWrappedVaultBundle` (instead of `recordHolder.wrappedVaultBundle` and `recoveryWrappedVaultBundle`) and inserts the single `is_kms_slot = true` row.
  - `GET /keys/vault`: For `tenant-kms` **Tenants**, returns the active epoch's `is_kms_slot = true` wrapped bundle (along with `keyProviderKind`, `kmsEndpoint`, `kmsKeyUri`) to any active `RecordHolder` in that **Tenant**.
  - `POST /keys/grant`: Returns `409 Conflict` for `tenant-kms` **Tenants** (new `RecordHolders` use the shared KMS slot governed by **KeyAccessService**).
  - `GET /keys/recovery-slot` and `POST /keys/recover`: Return `409 Conflict` for `tenant-kms` **Tenants** (no **Custodian** recovery slot exists in HYOK mode).
  - `GET /keys/rotation-context` and `POST /keys/rotate`: Support `tenant-kms` **Tenants** accepting a single `kmsWrappedVaultBundle` for epoch `v+1` plus exact-set `rewrappedRecords`, deleting previous-epoch rows, clearing `rotation_required`, and logging `KEY_ROTATE`.
  - `POST /tenant/shred`: Works identically for `tenant-kms` **Tenants**, deleting all `tenant_vault_keys` (including the KMS slot) and nullifying all `wrapped_dek` rows without contacting Azure.

### Workbench UI, Demo Seed & Setup Wizard

- **Demo Seed CLI**: Add **Maple Health Authority** as a third pre-seeded **Tenant** in `tenant-kms` mode (running against a local **KeyAccessService** instance during seeding, writing its HYOK metadata and **Tenant** IdP credentials into the demo manifest).
- **Workbench UI**:
  - Display the active **Tenant**'s key-wrapping mode badge (`Client Asymmetric + Shamir` vs. `HYOK: KeyAccessService`) in the switcher.
  - In **Role & Key Management**, hide Shamir **Custodian** recovery and per-member `Grant Vault Key` actions for `tenant-kms` **Tenants**, and instead display the **TenantMasterKey** status + **"Disable / Re-enable TenantMasterKey (Kill-Switch)"** toggle.
- **Azure Key Vault Setup Guide / Wizard**: Provide an interactive setup script/wizard for creating the `canadacentral` Azure Resource Group, Standard Key Vault, RSA key, and least-privilege Service Principal, outputting the exact env vars for `npm run test:azure-kms` and `dev:kms`.

## Testing Decisions

### What Makes a Good Test

- Tests verify **external, observable security and functional behavior** at public boundaries—never internal helpers or private fields.
- Every test uses real WebCrypto, real HTTP calls, real PostgreSQL with `FORCE ROW LEVEL SECURITY`, and real Ed25519 checkpoints—zero mocked cryptography and zero mocked database policies.

### Testing Seams

1. **Primary Seam (Existing, extended)**: **Client SDK (`ZeroTrustClient` + `TenantKmsKeyProvider`) → Live Backend HTTP API + Live `KeyAccessService` (`LocalKmsBackend`) → Real PostgreSQL with RLS + External Ed25519 Checkpoint Store**
   - Proves:
     - Full `tenant-kms` onboarding, **HealthRecord** create/version/blind-lookup/decrypt/shred, and zero-friction new-**RecordHolder** access without `grantVaultKey`.
     - **Split-Trust Identity Proof**: Forging a JWT with the vendor's `JWT_SECRET` (or sending a `TenantAdmin`/`TenantManager` token) is rejected by **KeyAccessService** with `403`.
     - **Instant HYOK Kill-Switch Proof**: Disabling the **TenantMasterKey** immediately causes **HealthRecord** decryption to fail without touching PostgreSQL; re-enabling restores decryption; revoking a **Member** in **KeyAccessService** immediately blocks their unwraps.
     - **HYOK Forward Secrecy Proof**: Rotating the Vault Key to epoch `v+1` via **KeyAccessService** re-wraps all active DEKs so a revoked **RecordHolder** with a cached `v1` Vault Bundle cannot unwrap `v2` DEKs from a raw SQL dump.
     - **Vendor DB Breach & Shredding Proof**: Zero plaintext, zero Azure credentials, and zero **Custodian** recovery slots in PostgreSQL; `POST /tenant/shred` renders all records unreadable while keeping **AuditEntries** verifiable.
     - **Coexistence Proof**: `client-asymmetric` **Tenants** and `tenant-kms` **Tenants** coexist in the same PostgreSQL database with full cross-**Tenant** isolation.
2. **Live Cloud Seam (Env-Gated)**: **Same Client SDK + `KeyAccessService` (`AzureKeyVaultBackend`) → Real Azure Key Vault (`canadacentral`, Standard RSA key)**
   - Runs via `npm run test:azure-kms` when `AZURE_KEY_VAULT_TEST=true` and Azure credentials/key URI env vars are provided; skipped cleanly during default `npm test` / CI.
   - Proves real `@azure/keyvault-keys` `RSA-OAEP-256` wrap/unwrap, real Azure RBAC authentication, and real Azure Key Vault key-disable kill-switch behavior end-to-end.
3. **UI Boundary (Existing)**: **Zero-Trust Workbench Web UI**
   - Verified via TypeScript typechecking, Vite production build, and live interactive smoke verification.

### Prior Art

Follows the exact integration and adversarial proof pattern established in the existing Ticket 01–07 Vitest suites against live Fastify + real PostgreSQL with RLS.

## Out of Scope

- **Live migration between `client-asymmetric` and `tenant-kms`**: Key-wrapping mode is selected at **Tenant** onboarding only in this phase.
- **AWS KMS, GCP Cloud KMS, and HashiCorp Vault backends**: The `KmsBackend` interface is designed for them, but only `LocalKmsBackend` and `AzureKeyVaultBackend` are implemented in this phase.
- **Full interactive browser OAuth2/PKCE Entra ID login flow**: **KeyAccessService** includes an Entra ID JWKS verifier seam, while the PoC Workbench UI uses local **Tenant** IdP token minting so evaluators can test HYOK immediately without configuring an Entra ID App Registration.
- **Automated browser E2E tests (Playwright/Cypress)**: UI verification remains typecheck + production build + manual smoke verification.

## Further Notes

- All domain terms strictly follow `GLOSSARY.md`, including the newly added **KeyAccessService** and **TenantMasterKey** terms.
- Architectural rationale is captured in `ADR-0006` (`docs/adr/0006-tenant-kms-hyok-via-key-access-service.md`).
- Never commit Azure credentials, Service Principal secrets, or `.env` files to git; live Azure testing reads strictly from environment variables.
