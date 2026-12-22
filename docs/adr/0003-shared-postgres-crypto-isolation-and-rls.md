# Shared PostgreSQL with Cryptographic Isolation and Row-Level Security

All **Tenants** share a single PostgreSQL database where cryptographic isolation (unique per-**Tenant** keys) provides the hard guarantee against cross-tenant data disclosure, reinforced by PostgreSQL Row-Level Security (RLS) as defense-in-depth at the storage layer. This avoids the operational overhead of provisioning physical databases per **Tenant** in the prototype while allowing automated tests to prove that even bypassing SQL isolation yields unreadable ciphertext.
