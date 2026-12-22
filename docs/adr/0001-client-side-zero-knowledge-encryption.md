# Client-Side Zero-Knowledge Encryption with M-of-N Custodian Recovery

All symmetric encryption and decryption of **HealthRecords** executes strictly on the client (browser/CLI) using WebCrypto; the vendor API and database only ever handle ciphertext and wrapped keys. Key durability and recovery against key loss are handled via **Shamir's Secret Sharing** (M-of-N **Custodian** quorum) rather than vendor-held escrow, while keeping the key-wrapping layer behind an interface so **Tenant**-owned KMS (HYOK) can be added as an optional enterprise mode later.

## Considered Options

- **Client-side zero-knowledge + M-of-N Custodian recovery (Chosen)**: Zero infrastructure burden for **Tenants**, mathematically prevents vendor-breach exposure even on a compromised live server.
- **Browser-to-Tenant-KMS (HYOK)**: Deferred as a future enterprise option; requires each **Tenant** to operate an external KMS/proxy.
- **Server-side BYOK**: Rejected because a compromised live vendor server could intercept plaintext in memory.
