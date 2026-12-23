# 01: Standalone KeyAccessService with Local KMS Backend and split-trust Tenant IdP verification

**What to build:** Build the standalone **Tenant**-operated **KeyAccessService** (completely separate from the vendor API server) with pluggable `KmsBackend` (`LocalKmsBackend`) and `TenantTokenVerifier` (independent **Tenant** IdP JWT verifier + Microsoft Entra ID JWKS verifier seam), expose wrap/unwrap/status/policy endpoints, implement `TenantKmsKeyProvider` in the Client SDK, and prove split-trust identity isolation and instant key/member kill-switches automatically.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] Standalone **KeyAccessService** exposes `GET /health`, `POST /v1/wrap`, `POST /v1/unwrap`, `GET /v1/keys/status`, `POST /v1/policy/kill-switch`, and `POST /v1/policy/revoke-member` backed by a pluggable `KmsBackend` interface with a default `LocalKmsBackend` (RSA-OAEP-256 + AES-256-GCM hybrid wrapping).
- [ ] **KeyAccessService** validates an independent **Tenant**-issued IdP JWT (via a pluggable `TenantTokenVerifier` supporting both a local **Tenant**-owned signing key and a Microsoft Entra ID JWKS verifier seam) and rejects forged vendor JWTs, invalid signatures, cross-**Tenant** tokens, and non-`RecordHolder` tokens with `403 Forbidden`.
- [ ] `TenantKmsKeyProvider` in the shared Client SDK implements `KeyWrappingProvider` (`kind = 'tenant-kms'`) and wraps/unwraps `TenantVaultBundle` payloads directly against **KeyAccessService** without contacting the vendor API.
- [ ] Automated **Split-Trust & Kill-Switch Proof**: proves valid `RecordHolder` **Tenant** IdP tokens wrap/unwrap cleanly, vendor-signed JWTs and `TenantAdmin`/`TenantManager` tokens are rejected with `403`, disabling the **TenantMasterKey** via kill-switch immediately blocks unwrapping (and re-enabling restores it), and revoking a **Member** in **KeyAccessService** immediately blocks their unwraps.
