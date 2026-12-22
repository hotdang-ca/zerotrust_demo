# 01: Tenant onboarding, split-password auth, and PostgreSQL RLS foundation

**What to build:** Enable a new **Tenant** to onboard to the platform with client-side key generation and authenticate **Members** without the vendor ever seeing raw passwords, decrypted private keys, or unwrapped Vault Keys. Provision the TypeScript workspace, Docker Compose PostgreSQL database with non-superuser Row-Level Security (`app_user`), the Client SDK's `KeyWrappingProvider` seam, split-password derivation, asymmetric keypair generation, Shamir 2-of-3 **RecoveryShare** generation, and the onboarding/login HTTP API.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] Docker Compose boots PostgreSQL with migrations applied and `ENABLE` + `FORCE ROW LEVEL SECURITY` active on all tenant-scoped tables for the non-superuser application role.
- [ ] Onboarding a **Tenant** via the Client SDK generates an epoch-1 **Tenant** Vault Bundle (Vault Key + Blind Index Key) and 3 **RecoveryShares** (2-of-3 threshold) strictly on the client, uploading only wrapped keys and a recovery slot to the server.
- [ ] **Member** registration and login use client-side split password derivation so the server authenticates sessions with JWTs while never receiving the raw password or decrypted private key.
- [ ] The Client SDK exposes a clean `KeyWrappingProvider` interface with a default client-side asymmetric implementation (preserving the seam for future HYOK/Tenant-KMS per ADR-0001).
- [ ] Automated integration tests onboard two **Tenants** (e.g., Acme Corp and Globex Corp), authenticate their initial **TenantAdmin** and **RecordHolder** **Members**, and prove via raw SQL inspection that zero raw passwords, zero decrypted private keys, and zero unwrapped Vault Keys exist in PostgreSQL.
