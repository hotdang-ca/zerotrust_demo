# 07: Zero-Trust Workbench Web UI and demo seed CLI

**What to build:** Deliver a single-command seed CLI (populating Acme Corp and Globex Corp with **Members**, **Employees**, **Custodians** with printable **RecoveryShares**, and sample **HealthRecords**) and a minimal React + Vite **Zero-Trust Workbench** single-page UI that calls the shared Client SDK to interactively demonstrate every zero-trust guarantee live.

**Blocked by:** 05: Two-step RecordHolder revocation and Vault Key epoch rotation; 06: 2-of-3 Custodian Shamir recovery and per-record / per-Tenant CryptoShredding

**Status:** ready-for-agent

- [ ] A CLI seed script boots against PostgreSQL and the API to create two pre-seeded **Tenants** (Acme Corp and Globex Corp), each with `RecordHolder`, `TenantAdmin`, and `TenantManager` **Members**, sample **Employees**, 3 **Custodian** **RecoveryShares**, and initial encrypted **HealthRecords**.
- [ ] A `DEMO_MODE=true`-gated vendor DB inspector endpoint returns raw PostgreSQL rows (ciphertext, IV, wrapped DEKs, opaque blind indexes) for the UI's live **"What the Vendor DB Sees"** panel.
- [ ] The **Zero-Trust Workbench Web UI** delegates all cryptography and API calls to the shared Client SDK and provides:
  - **Tenant & Member Switcher** (showing active custom **Role** display name and capability)
  - **HealthRecord Workbench** (create, append **HealthRecordVersion**, blind-index **Employee** lookup, decrypt/view, **CryptoShredding**, plus live **"What the Vendor DB Sees"** panel)
  - **Role & Key Management Panel** (rename **Roles**, create/revoke **RecordHolder**, trigger Vault Key epoch rotation, run **2-of-3 Custodian** recovery)
  - **Tamper-Evident Audit Log Viewer** (list **AuditEntries**, run **Verify Chain**, and trigger **"Simulate DB Tampering"** to demonstrate immediate breach detection)
- [ ] The entire workspace typechecks cleanly, builds for production, and passes the full automated integration and adversarial proof suite in a single command.
