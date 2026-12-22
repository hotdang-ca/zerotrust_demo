# Keyed HMAC Blind Indexes for Employee Record Lookup

Rather than storing plaintext `employee_id` foreign keys on **HealthRecords**, clients compute a keyed HMAC blind index using a **Tenant**-only HMAC key and store that opaque token for lookup. This prevents the vendor (or a database attacker) from correlating multiple **HealthRecords** to an identifiable **Employee** or inferring how frequently an individual seeks mental-health support.

## Considered Options

- **Keyed HMAC blind index (Chosen)**: Enables exact-match lookup by **Employee** for authorized **RecordHolders** while hiding **Employee** identity and record-count correlation from the vendor.
- **Pseudonymous plaintext `employee_id`**: Rejected because record frequency per **Employee** is itself sensitive mental-health metadata.
