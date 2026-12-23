# Tenant-Owned KMS (HYOK) via Standalone KeyAccessService

**Tenants** may optionally onboard in `tenant-kms` (Hold Your Own Key) mode instead of `client-asymmetric` mode, wrapping their **TenantVaultBundle** under a **TenantMasterKey** held in Azure Key Vault (Standard-tier RSA `RSA-OAEP-256` hybrid wrapping). To preserve strict zero-knowledge isolation (ADR-0001), `@zerotrust/sdk` calls a standalone **Tenant**-operated **KeyAccessService** (`packages/kms-proxy`) directly from the client using an independent **Tenant**-issued IdP JWT (with an Entra ID JWKS verifier seam), so the vendor API never holds Azure credentials, never calls Azure Key Vault, and cannot forge an unwrap request even if the vendor's JWT secret is compromised.

## Considered Options

- **Browser-to-KeyAccessService HYOK with independent Tenant IdP JWT (Chosen)**: Matches industry-standard HYOK (Google KACLS, Microsoft Purview DKE), keeps `packages/server` 100% blind to Azure credentials and plaintext keys, and enables an instant **Tenant**-controlled kill-switch by disabling the **TenantMasterKey** in Azure Key Vault.
- **Vendor server-side BYOK**: Rejected because a compromised live vendor server could unwrap keys in memory.
- **Direct browser-to-Azure-Key-Vault SDK calls**: Rejected because browsers cannot safely hold Azure Service Principal credentials or enforce custom **Role** / revocation policies without a **KeyAccessService** boundary.

## Consequences

- `tenant-kms` **Tenants** store a single tenant-wide KMS-wrapped slot per Vault Key epoch (`is_kms_slot = true`, `member_id = NULL`) and omit **Custodian** **RecoveryShares** so disabling the **TenantMasterKey** in Azure Key Vault is an absolute, unbypassable kill-switch.
- Both instant **TenantMasterKey** / **KeyAccessService** kill-switch revocation and Vault Key epoch rotation (`POST /keys/rotate` for forward secrecy against cached prior-epoch bundles) are supported.
- Full-**Tenant** **CryptoShredding** (`POST /tenant/shred`) destroys all vendor-stored wrapped keys and DEKs without touching Azure; disabling or purging the **TenantMasterKey** remains strictly a **Tenant**-side action.
