# 05: Workbench UI HYOK mode, Maple Health Authority seed, and live kill-switch demo

**What to build:** Seed a third pre-seeded **Tenant** (**Maple Health Authority**) in `tenant-kms` HYOK mode alongside Acme Corp and Globex Corp, add a `dev:kms` dev script, and update the **Zero-Trust Workbench Web UI** so evaluators can switch into a HYOK **Tenant** and toggle the **TenantMasterKey** kill-switch live in the browser.

**Blocked by:** 03: HYOK kill-switch, Vault Key epoch rotation forward secrecy, and full-Tenant CryptoShredding

**Status:** ready-for-agent

- [ ] The demo seed CLI (`npm run seed`) provisions **Maple Health Authority** in `tenant-kms` mode (with `RecordHolder`, `TenantAdmin`, `TenantManager`, sample **Employees**, and encrypted **HealthRecords**) alongside Acme Corp and Globex Corp, and writes its HYOK metadata into the demo manifest.
- [ ] Root workspace scripts include `dev:kms` to run **KeyAccessService** locally (supporting either `LocalKmsBackend` by default or `AzureKeyVaultBackend` when Azure env vars are set), and the Workbench Vite proxy routes **KeyAccessService** calls cleanly in dev mode.
- [ ] The **Zero-Trust Workbench Web UI** displays the active **Tenant**'s key-wrapping mode badge (`Client Asymmetric + Shamir` vs. `HYOK: KeyAccessService`) in the switcher, hides **Custodian** recovery and per-member Vault Key grant controls for `tenant-kms` **Tenants**, and provides a live **"Disable / Re-enable TenantMasterKey (Kill-Switch)"** toggle that visibly blocks and restores **HealthRecord** decryption.
- [ ] The entire workspace passes `npm run check` (Prettier, TypeScript typecheck across all packages, Vite production build, and full automated test suite).
