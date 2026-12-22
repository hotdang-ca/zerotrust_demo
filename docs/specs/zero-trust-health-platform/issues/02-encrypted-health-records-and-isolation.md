# 02: Encrypted HealthRecord lifecycle, blind Employee lookup, and cross-Tenant isolation

**What to build:** Enable **TenantAdmins** to manage their **Tenant**'s **Employee** directory and enable **RecordHolders** to create, look up, decrypt, and append immutable **HealthRecordVersions** for **Employees** using client-side AES-256-GCM envelope encryption and keyed HMAC blind indexes. Prove mathematically and at the database layer that neither the vendor nor another **Tenant** can read **HealthRecords** or correlate records to **Employees**.

**Blocked by:** 01: Tenant onboarding, split-password auth, and PostgreSQL RLS foundation

**Status:** ready-for-agent

- [ ] **TenantAdmin** can create and list **Employees** in their **Tenant**, and **RecordHolder** can view the **Employee** directory.
- [ ] **RecordHolder** can create a **HealthRecord** encrypted client-side with a unique per-record AES-256-GCM DEK (with AAD binding **Tenant**, **HealthRecord**, and version) wrapped by the active **Tenant** Vault Key, tagged only with a client-computed HMAC blind index for the **Employee**.
- [ ] **RecordHolder** can search **HealthRecords** for a specific **Employee** using the blind index, decrypt the record locally, and append new immutable **HealthRecordVersions** without overwriting prior versions (enforced by API and database immutability trigger).
- [ ] Automated **Vendor DB Breach Proof**: dumping all PostgreSQL tables confirms zero plaintext mental-health content and zero unblinded **Employee**-to-**HealthRecord** links exist in storage.
- [ ] Automated **Cross-Tenant Isolation Proof**: **Tenant B**'s **RecordHolder** is blocked by API and PostgreSQL RLS from reading **Tenant A**'s **HealthRecords** or **Employees**, and extracting **Tenant A**'s raw ciphertext and wrapped DEK via privileged SQL proves **Tenant B**'s Vault Key cannot decrypt it.
