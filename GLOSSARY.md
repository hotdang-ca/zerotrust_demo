# Zero-Trust Employee Health Platform

A multi-tenant platform for storing and auditing sensitive employee mental-health data where the platform vendor has no access to plaintext records.

## Language

### Core Actors & Tenancy

**Tenant**:
An employer organization that subscribes to the platform and owns its **Employees**, **Members**, **Roles**, and **HealthRecords**.
_Avoid_: Client, company, customer, account

**Employee**:
An individual belonging to a **Tenant** who is the subject of one or more **HealthRecords**.
_Avoid_: Subject, patient, worker

**Member**:
A user account belonging to a **Tenant** that authenticates to the platform and holds a **Role**.
_Avoid_: User, operator, staff

**Role**:
A named permission boundary within a **Tenant** backed by one of three fixed capability types (`RecordHolder`, `TenantAdmin`, `TenantManager`), whose display name may be customized per **Tenant**.
_Avoid_: Group, tier, profile

**RecordHolder**:
The **Role** capability authorized to read, create, version, and crypto-shred **HealthRecords** within its **Tenant**.
_Avoid_: Clinician (as a hardcoded system name), editor

**TenantAdmin**:
The **Role** capability authorized to manage **Members**, customize **Role** display names, and inspect **AuditEntries** within its **Tenant**, without access to plaintext **HealthRecords**.
_Avoid_: Superuser, owner

**TenantManager**:
The standard **Role** capability that can view **Members** within its **Tenant**, with no access to **HealthRecords**.
_Avoid_: Viewer, regular user

### Records & Lifecycle

**HealthRecord**:
A sensitive mental-health record about an **Employee**, composed of one or more immutable **HealthRecordVersions** and accessible only to **RecordHolders** within the same **Tenant**.
_Avoid_: Document, entry, note, payload

**HealthRecordVersion**:
An immutable snapshot of a **HealthRecord** created on initial write or subsequent edit, preserving full clinical history.
_Avoid_: Revision, diff, edit

**CryptoShredding**:
The permanent, irreversible destruction of a **HealthRecord** (or an entire **Tenant**'s data) by destroying its encryption keys so the remaining ciphertext can never be decrypted.
_Avoid_: Hard delete, purge, wipe

### Recovery & Auditing

**Custodian**:
A designated **Tenant** officer who holds a **RecoveryShare** and participates in a threshold quorum to restore **Tenant** access if all **RecordHolder** keys are lost.
_Avoid_: Escrow agent, backup admin

**RecoveryShare**:
One cryptographic fragment of a **Tenant**'s recovery secret, useless on its own until combined with a threshold number of other shares from **Custodians**.
_Avoid_: Backup key, recovery code

**KeyAccessService**:
The **Tenant**-operated service that enforces **Tenant** access policy and wraps or unwraps keys using the **Tenant**'s external KMS without exposing keys to the platform vendor.
_Avoid_: KMS proxy, key server, escrow service

**TenantMasterKey**:
A **Tenant**-owned cryptographic key held inside the **Tenant**'s external KMS or HSM that wraps the **Tenant**'s Vault Key without ever leaving the KMS boundary.
_Avoid_: CMK, KEK, root key, BYOK key

**AuditEntry**:
An immutable, tamper-evident record of an allowed or denied read, write, shred, or key-lifecycle action scoped to a **Tenant**, containing no sensitive record content.
_Avoid_: Log, event, trail
