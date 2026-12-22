# Hash-Chained Audit Log with External Signed Checkpoints

Every read, write, shred, key-lifecycle, and denied-access event appends an **AuditEntry** to a per-**Tenant** SHA-256 hash chain in PostgreSQL, anchored to an Ed25519-signed checkpoint stored outside the database. Anchoring the chain tip externally ensures that even an attacker with full SQL write access who rewrites both a row and all downstream hashes is caught during audit verification.
