# 03: Role management, custom Role display names, and separation-of-duties enforcement

**What to build:** Enable **TenantAdmins** to provision **Members**, assign **Roles** (`RecordHolder`, `TenantAdmin`, `TenantManager`), and customize **Role** display names per **Tenant**; enable **TenantManagers** to view **Members** only; and enable existing **RecordHolders** to cryptographically grant Vault Key access to newly appointed **RecordHolders** without **TenantAdmin** ever touching decryption keys.

**Blocked by:** 02: Encrypted HealthRecord lifecycle, blind Employee lookup, and cross-Tenant isolation

**Status:** ready-for-agent

- [ ] **TenantAdmin** can create **Members**, list **Members**, and customize the display name of any **Role** within their **Tenant** (e.g., renaming `RecordHolder` to "Clinical Counselor") without altering underlying capabilities.
- [ ] **RecordHolder** and **TenantManager** receive `403 Forbidden` if they attempt to rename **Roles** or manage **Members**.
- [ ] **TenantManager** can list **Members** in their **Tenant**, and receives `403 Forbidden` on all **HealthRecord**, **Employee**, and key-vault endpoints.
- [ ] **TenantAdmin** receives `403 Forbidden` on all **HealthRecord** and key-vault endpoints and holds zero wrapped Vault Keys in PostgreSQL (separation of duties).
- [ ] An existing **RecordHolder** can grant Vault Key access to a newly appointed **RecordHolder** by wrapping the active Vault Bundle with the new **Member**'s public key on the client, enabling the new **RecordHolder** to decrypt existing and new **HealthRecords**.
