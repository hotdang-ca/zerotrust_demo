# 04: Real Azure Key Vault backend, live `canadacentral` proof test, and interactive setup wizard

**What to build:** Implement `AzureKeyVaultBackend` inside **KeyAccessService** using Standard-tier RSA (`RSA-OAEP-256`) hybrid wrapping against real Azure Key Vault, add an env-gated end-to-end live Azure proof test, and provide an interactive setup wizard for provisioning the `canadacentral` Key Vault and least-privilege Service Principal.

**Blocked by:** 03: HYOK kill-switch, Vault Key epoch rotation forward secrecy, and full-Tenant CryptoShredding

**Status:** ready-for-agent

- [ ] `AzureKeyVaultBackend` implements `KmsBackend` using the official Azure Key Vault Keys and Azure Identity SDKs with Standard-tier RSA `RSA-OAEP-256` `wrapKey`/`unwrapKey` hybrid wrapping and real Azure Key Vault key enable/disable status toggles.
- [ ] **KeyAccessService** selects `AzureKeyVaultBackend` when configured via environment variables (and defaults to `LocalKmsBackend` otherwise), keeping the vendor API server completely free of Azure SDK dependencies and credentials.
- [ ] An env-gated live integration test (`npm run test:azure-kms`, skipped in default `npm test` unless `AZURE_KEY_VAULT_TEST=true`) proves end-to-end `tenant-kms` onboarding, encrypted **HealthRecord** decryption, real Azure Key Vault key-disable kill-switch failure, and key re-enable recovery against a live Azure Key Vault in `canadacentral`.
- [ ] An interactive setup wizard (or guided bash script) walks a human through creating the Azure Resource Group, Standard Key Vault (`canadacentral`), RSA **TenantMasterKey**, and least-privilege Service Principal (`Key Vault Crypto User` / key management role) and outputs the required env vars without writing secrets to git.
