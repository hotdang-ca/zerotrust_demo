# Envelope Encryption with Two-Step Key Rotation on Revocation

Each **HealthRecord** is encrypted client-side with a unique symmetric Data Encryption Key (DEK, AES-256-GCM) wrapped by the **Tenant**'s epoch-versioned Vault Key, which is in turn asymmetrically wrapped per **RecordHolder** using their personal public key. Because **TenantAdmin** never holds the Vault Key (separation of duties), revoking a **RecordHolder** is a two-step protocol: **TenantAdmin** immediately revokes the role, deletes the member's wrapped key, and flags `rotation_required`; the next active **RecordHolder** (or a 2-of-3 **Custodian** quorum) rotates the Vault Key to a new epoch and re-wraps existing DEKs for remaining **RecordHolders**.

## Consequences

- **CryptoShredding** a single **HealthRecord** destroys its wrapped DEK; shredding a **Tenant** destroys all wrapped Vault Keys and **RecoveryShares**.
- A revoked **RecordHolder** loses API access immediately and cannot decrypt new or re-wrapped records even if they cached an older Vault Key.
