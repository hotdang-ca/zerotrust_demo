import { useEffect, useState, type FormEvent } from 'react';
import type {
  DecryptedHealthRecord,
  EmployeeSummary,
  VendorDbView,
  ZeroTrustClient,
} from '@zerotrust/sdk';
import { formatError } from '../formatError.js';

interface HealthRecordWorkbenchProps {
  client: ZeroTrustClient;
  refreshNonce: number;
  onMutated: () => void;
  onStatus: (message: string, kind: 'success' | 'error') => void;
}

export function HealthRecordWorkbench({
  client,
  refreshNonce,
  onMutated,
  onStatus,
}: HealthRecordWorkbenchProps) {
  const [employees, setEmployees] = useState<EmployeeSummary[]>([]);
  const [selectedEmployeeId, setSelectedEmployeeId] = useState<string>('');
  const [records, setRecords] = useState<DecryptedHealthRecord[]>([]);
  const [vendorView, setVendorView] = useState<VendorDbView | null>(null);
  const [vendorError, setVendorError] = useState<string | null>(null);
  const [accessError, setAccessError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Create HealthRecord form
  const [summary, setSummary] = useState('');
  const [notes, setNotes] = useState('');
  const [riskLevel, setRiskLevel] = useState<'low' | 'moderate' | 'high'>('moderate');

  // Append HealthRecordVersion form
  const [appendTargetId, setAppendTargetId] = useState<string | null>(null);
  const [appendSummary, setAppendSummary] = useState('');
  const [appendNotes, setAppendNotes] = useState('');
  const [appendRiskLevel, setAppendRiskLevel] = useState<'low' | 'moderate' | 'high'>('low');

  async function refreshVendorDb() {
    try {
      const view = await client.getVendorDbView();
      setVendorView(view);
      setVendorError(null);
    } catch (err) {
      setVendorError(formatError(err));
      setVendorView(null);
    }
  }

  async function loadEmployeesAndVendor() {
    setBusy(true);
    setAccessError(null);
    if (client.session.member.roleCapability === 'TenantManager') {
      setEmployees([]);
      setSelectedEmployeeId('');
      setVendorView(null);
      setVendorError(
        'TenantManagers cannot inspect Employees, HealthRecords, or the Vendor DB View. Click "Refresh DB View" to test 403 + DENIED auditing.',
      );
      setBusy(false);
      return;
    }

    try {
      const list = await client.listEmployees();
      setEmployees(list);
      const nextEmployeeId = list.some((e) => e.id === selectedEmployeeId)
        ? selectedEmployeeId
        : (list[0]?.id ?? '');
      setSelectedEmployeeId(nextEmployeeId);
    } catch (err) {
      setEmployees([]);
      setAccessError(formatError(err));
    }
    await refreshVendorDb();
    setBusy(false);
  }

  useEffect(() => {
    setRecords([]);
    setAppendTargetId(null);
    void loadEmployeesAndVendor();
  }, [client, refreshNonce]);

  async function handleBlindLookup(employeeId: string) {
    if (!employeeId) return;
    setBusy(true);
    setAccessError(null);
    try {
      const found = await client.searchHealthRecordsByEmployee(employeeId);
      setRecords(found);
      onStatus(
        `Blind-index lookup returned ${found.length} decrypted HealthRecord(s) for Employee.`,
        'success',
      );
      await refreshVendorDb();
    } catch (err) {
      const msg = formatError(err);
      setAccessError(msg);
      setRecords([]);
      onStatus(`HealthRecord lookup blocked: ${msg}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateRecord(event: FormEvent) {
    event.preventDefault();
    if (!selectedEmployeeId || !summary.trim() || !notes.trim()) return;
    setBusy(true);
    setAccessError(null);
    try {
      const created = await client.createHealthRecord({
        employeeId: selectedEmployeeId,
        payload: {
          summary: summary.trim(),
          notes: notes.trim(),
          riskLevel,
        },
      });
      setSummary('');
      setNotes('');
      setRecords((prev) => [...prev, created]);
      onStatus(
        `Encrypted & stored HealthRecord ${created.id.slice(0, 8)}… client-side (AES-256-GCM + HMAC blind index).`,
        'success',
      );
      onMutated();
      await refreshVendorDb();
    } catch (err) {
      const msg = formatError(err);
      setAccessError(msg);
      onStatus(`Create HealthRecord failed: ${msg}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleAppendVersion(event: FormEvent) {
    event.preventDefault();
    if (!appendTargetId || !appendSummary.trim() || !appendNotes.trim()) return;
    setBusy(true);
    try {
      const updated = await client.appendHealthRecordVersion(appendTargetId, {
        summary: appendSummary.trim(),
        notes: appendNotes.trim(),
        riskLevel: appendRiskLevel,
      });
      setRecords((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      setAppendTargetId(null);
      setAppendSummary('');
      setAppendNotes('');
      onStatus(
        `Appended immutable HealthRecordVersion v${updated.versions.length} to ${updated.id.slice(0, 8)}….`,
        'success',
      );
      onMutated();
      await refreshVendorDb();
    } catch (err) {
      onStatus(`Append version failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleShredRecord(healthRecordId: string) {
    setBusy(true);
    try {
      await client.shredHealthRecord(healthRecordId);
      setRecords((prev) => prev.filter((r) => r.id !== healthRecordId));
      onStatus(
        `Crypto-shredded HealthRecord ${healthRecordId.slice(0, 8)}… (wrapped_dek destroyed; ciphertext permanently unreadable).`,
        'success',
      );
      onMutated();
      await refreshVendorDb();
    } catch (err) {
      onStatus(`CryptoShredding failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid-2">
      <div className="card stack">
        <div>
          <h2 style={{ margin: 0 }}>Client-Decrypted HealthRecord Workbench</h2>
          <p className="subtitle">
            All encryption, decryption, and HMAC blind-index computation happen locally via
            @zerotrust/sdk.
          </p>
        </div>

        {accessError && <div className="banner error">{accessError}</div>}

        <div className="row">
          <label htmlFor="employee-lookup-select" style={{ fontWeight: 600, fontSize: '0.875rem' }}>
            Employee:
          </label>
          <select
            id="employee-lookup-select"
            value={selectedEmployeeId}
            onChange={(e) => setSelectedEmployeeId(e.target.value)}
            disabled={busy || employees.length === 0}
          >
            {employees.map((emp) => (
              <option key={emp.id} value={emp.id}>
                {emp.employeeCode} — {emp.fullName}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="primary"
            onClick={() => void handleBlindLookup(selectedEmployeeId)}
            disabled={busy || !selectedEmployeeId}
          >
            Blind-Index Lookup &amp; Decrypt
          </button>
        </div>

        <form onSubmit={(e) => void handleCreateRecord(e)} className="stack record-card">
          <h3 style={{ margin: 0, fontSize: '0.95rem' }}>Create Encrypted HealthRecord</h3>
          <div className="field">
            <label htmlFor="hr-summary">Summary</label>
            <input
              id="hr-summary"
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="e.g., Counseling intake session"
              required
            />
          </div>
          <div className="field">
            <label htmlFor="hr-notes">Confidential Notes (encrypted client-side)</label>
            <textarea
              id="hr-notes"
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Plaintext never leaves the browser..."
              required
            />
          </div>
          <div className="row">
            <label htmlFor="hr-risk" style={{ fontWeight: 600, fontSize: '0.875rem' }}>
              Risk Level:
            </label>
            <select
              id="hr-risk"
              value={riskLevel}
              onChange={(e) => setRiskLevel(e.target.value as 'low' | 'moderate' | 'high')}
            >
              <option value="low">low</option>
              <option value="moderate">moderate</option>
              <option value="high">high</option>
            </select>
            <button type="submit" className="primary" disabled={busy || !selectedEmployeeId}>
              Encrypt &amp; Save HealthRecord
            </button>
          </div>
        </form>

        <div className="stack">
          <h3 style={{ margin: 0, fontSize: '0.95rem' }}>
            Decrypted HealthRecords ({records.length})
          </h3>
          {records.map((rec) => (
            <article key={rec.id} className="record-card stack">
              <div className="row" style={{ justifyContent: 'space-between' }}>
                <div>
                  <span className="mono">{rec.id.slice(0, 12)}…</span>{' '}
                  <span className="badge">Epoch v{rec.vaultKeyEpoch}</span>
                </div>
                <div className="row">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setAppendTargetId(rec.id);
                      setAppendSummary('');
                      setAppendNotes('');
                    }}
                  >
                    + Append Version
                  </button>
                  <button
                    type="button"
                    className="danger"
                    disabled={busy}
                    onClick={() => void handleShredRecord(rec.id)}
                  >
                    Crypto-Shred
                  </button>
                </div>
              </div>

              {rec.versions.map((v) => (
                <div key={v.id} className="version-item">
                  <div>
                    <strong>
                      v{v.versionNumber}: {v.payload.summary}
                    </strong>{' '}
                    {v.payload.riskLevel && <span className="badge">{v.payload.riskLevel}</span>}
                  </div>
                  <p style={{ margin: '0.25rem 0' }}>{v.payload.notes}</p>
                </div>
              ))}

              {appendTargetId === rec.id && (
                <form onSubmit={(e) => void handleAppendVersion(e)} className="stack">
                  <input
                    value={appendSummary}
                    onChange={(e) => setAppendSummary(e.target.value)}
                    placeholder="New version summary"
                    required
                  />
                  <textarea
                    rows={2}
                    value={appendNotes}
                    onChange={(e) => setAppendNotes(e.target.value)}
                    placeholder="New version confidential notes"
                    required
                  />
                  <div className="row">
                    <select
                      aria-label="New version risk level"
                      value={appendRiskLevel}
                      onChange={(e) =>
                        setAppendRiskLevel(e.target.value as 'low' | 'moderate' | 'high')
                      }
                    >
                      <option value="low">low</option>
                      <option value="moderate">moderate</option>
                      <option value="high">high</option>
                    </select>
                    <button type="submit" className="primary" disabled={busy}>
                      Save Immutable Version
                    </button>
                    <button type="button" onClick={() => setAppendTargetId(null)}>
                      Cancel
                    </button>
                  </div>
                </form>
              )}
            </article>
          ))}
          {records.length === 0 && (
            <p className="subtitle">
              Select an Employee and click &ldquo;Blind-Index Lookup &amp; Decrypt&rdquo; to load
              encrypted HealthRecords.
            </p>
          )}
        </div>
      </div>

      <div className="card stack">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <div>
            <h2 style={{ margin: 0 }}>What the Vendor DB Sees (Live PostgreSQL)</h2>
            <p className="subtitle">
              Raw rows via <code>GET /demo/vendor-db-view</code>: only ciphertext, IVs, wrapped
              DEKs, and opaque blind indexes.
            </p>
          </div>
          <button type="button" onClick={() => void refreshVendorDb()} disabled={busy}>
            Refresh DB View
          </button>
        </div>

        {vendorError && <div className="banner error">{vendorError}</div>}

        {vendorView && (
          <div className="stack">
            <div className="row">
              <span className="badge">Epoch v{vendorView.tenant.currentVaultEpoch}</span>
              <span className={`badge ${vendorView.tenant.rotationRequired ? 'warn' : 'ok'}`}>
                rotation_required: {String(vendorView.tenant.rotationRequired)}
              </span>
              {vendorView.tenant.shreddedAt && <span className="badge err">TENANT SHREDDED</span>}
            </div>

            <div
              tabIndex={0}
              role="region"
              aria-labelledby="vendor-records-caption"
              className="table-wrapper"
            >
              <table>
                <caption id="vendor-records-caption">
                  health_records ({vendorView.healthRecords.length})
                </caption>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>employee_blind_index (HMAC)</th>
                    <th>wrapped_dek</th>
                    <th>Epoch</th>
                    <th>Shredded</th>
                  </tr>
                </thead>
                <tbody>
                  {vendorView.healthRecords.map((r) => (
                    <tr key={r.id}>
                      <td className="mono">{r.id.slice(0, 8)}…</td>
                      <td className="mono">{r.employeeBlindIndex.slice(0, 18)}…</td>
                      <td className="mono">
                        {r.wrappedDek ? `${r.wrappedDek.slice(0, 18)}…` : 'NULL (shredded)'}
                      </td>
                      <td>v{r.vaultKeyEpoch}</td>
                      <td>{r.shreddedAt ? 'YES' : 'no'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div
              tabIndex={0}
              role="region"
              aria-labelledby="vendor-versions-caption"
              className="table-wrapper"
            >
              <table>
                <caption id="vendor-versions-caption">
                  health_record_versions ({vendorView.healthRecordVersions.length})
                </caption>
                <thead>
                  <tr>
                    <th>Record</th>
                    <th>Ver</th>
                    <th>ciphertext (AES-256-GCM)</th>
                    <th>iv</th>
                  </tr>
                </thead>
                <tbody>
                  {vendorView.healthRecordVersions.map((v) => (
                    <tr key={v.id}>
                      <td className="mono">{v.healthRecordId.slice(0, 8)}…</td>
                      <td>v{v.versionNumber}</td>
                      <td className="mono">{v.ciphertext.slice(0, 28)}…</td>
                      <td className="mono">{v.iv}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div
              tabIndex={0}
              role="region"
              aria-labelledby="vendor-keys-caption"
              className="table-wrapper"
            >
              <table>
                <caption id="vendor-keys-caption">
                  tenant_vault_keys ({vendorView.tenantVaultKeys.length})
                </caption>
                <thead>
                  <tr>
                    <th>Slot</th>
                    <th>Epoch</th>
                    <th>wrapped_vault_bundle</th>
                  </tr>
                </thead>
                <tbody>
                  {vendorView.tenantVaultKeys.map((k) => (
                    <tr key={k.id}>
                      <td>
                        {k.isRecoverySlot ? (
                          <span className="badge warn">Custodian Recovery Slot</span>
                        ) : (
                          <span className="mono">Member {k.memberId?.slice(0, 8)}…</span>
                        )}
                      </td>
                      <td>v{k.epoch}</td>
                      <td className="mono">{k.wrappedVaultBundle.slice(0, 28)}…</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
