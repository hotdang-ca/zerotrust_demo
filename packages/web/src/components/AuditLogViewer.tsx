import { useEffect, useState } from 'react';
import type {
  AuditEntrySummary,
  AuditVerificationResult,
  SignedAuditCheckpoint,
  TamperAuditMode,
  ZeroTrustClient,
} from '@zerotrust/sdk';
import { formatError } from '../formatError.js';

interface AuditLogViewerProps {
  client: ZeroTrustClient;
  refreshNonce: number;
  onStatus: (message: string, kind: 'success' | 'error') => void;
}

export function AuditLogViewer({ client, refreshNonce, onStatus }: AuditLogViewerProps) {
  const [entries, setEntries] = useState<AuditEntrySummary[]>([]);
  const [checkpoint, setCheckpoint] = useState<SignedAuditCheckpoint | null>(null);
  const [verification, setVerification] = useState<AuditVerificationResult | null>(null);
  const [tamperMode, setTamperMode] = useState<TamperAuditMode>('single-row');
  const [tamperSeq, setTamperSeq] = useState<string>('1');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function loadAudit() {
    setBusy(true);
    setError(null);
    try {
      const resp = await client.listAuditEntries();
      setEntries(resp.entries);
      setCheckpoint(resp.latestCheckpoint);
    } catch (err) {
      setError(formatError(err));
      setEntries([]);
      setCheckpoint(null);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    setVerification(null);
    void loadAudit();
  }, [client, refreshNonce]);

  async function handleVerify() {
    setBusy(true);
    setError(null);
    try {
      const res = await client.verifyAuditChain();
      setVerification(res);
      if (res.valid) {
        onStatus(
          `Audit chain verified (${res.entryCount} entries + Ed25519 external checkpoint valid).`,
          'success',
        );
      } else {
        onStatus(`TAMPERING DETECTED: ${res.issues.join(' | ')}`, 'error');
      }
    } catch (err) {
      const msg = formatError(err);
      setError(msg);
      onStatus(msg, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleTamper() {
    const seq = Number.parseInt(tamperSeq, 10);
    if (!Number.isInteger(seq) || seq < 1) {
      onStatus('Sequence number must be a positive integer.', 'error');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await client.simulateAuditTamper({
        mode: tamperMode,
        sequenceNumber: seq,
        newOutcome: 'TAMPERED',
      });
      onStatus(
        `Simulated ${res.mode} DB tampering at sequence #${res.sequenceNumber} (${res.rewrittenCount} row(s) altered). Verifying chain...`,
        'error',
      );
      await loadAudit();
      const verifyRes = await client.verifyAuditChain();
      setVerification(verifyRes);
    } catch (err) {
      const msg = formatError(err);
      setError(msg);
      onStatus(msg, 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack">
      <div className="card stack">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <div>
            <h2 style={{ margin: 0 }}>Tamper-Evident Audit Log Viewer</h2>
            <p className="subtitle">
              Per-Tenant SHA-256 hash chain anchored to external Ed25519 checkpoints outside
              PostgreSQL.
            </p>
          </div>
          <div className="row">
            <button type="button" onClick={() => void loadAudit()} disabled={busy}>
              Refresh
            </button>
            <button
              type="button"
              className="primary"
              onClick={() => void handleVerify()}
              disabled={busy}
            >
              Verify Chain &amp; Checkpoint
            </button>
          </div>
        </div>

        {error && <div className="banner error">{error}</div>}

        {verification && (
          <div className={`banner ${verification.valid ? 'success' : 'error'}`}>
            <strong>
              {verification.valid ? 'INTEGRITY VERIFIED' : 'INTEGRITY BREACH DETECTED'}
            </strong>{' '}
            — Hash Chain: {verification.chainValid ? 'VALID' : 'BROKEN'} | Ed25519 Checkpoint:{' '}
            {verification.checkpointValid ? 'VALID' : 'MISMATCH'}
            {verification.brokenSequenceNumber !== null && (
              <> | Broken at sequence #{verification.brokenSequenceNumber}</>
            )}
            {verification.issues.length > 0 && (
              <ul style={{ margin: '0.4rem 0 0', paddingInlineStart: '1.25rem' }}>
                {verification.issues.map((issue, idx) => (
                  <li key={idx}>{issue}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        <div className="row">
          <label htmlFor="tamper-mode" style={{ fontWeight: 600, fontSize: '0.875rem' }}>
            Demo Tamper Mode:
          </label>
          <select
            id="tamper-mode"
            value={tamperMode}
            onChange={(e) => setTamperMode(e.target.value as TamperAuditMode)}
            disabled={busy}
          >
            <option value="single-row">Single-row SQL edit (breaks SHA-256 chain)</option>
            <option value="full-chain-rewrite">
              Full-chain hash rewrite (caught by external Ed25519 checkpoint)
            </option>
          </select>
          <label htmlFor="tamper-seq" style={{ fontWeight: 600, fontSize: '0.875rem' }}>
            Seq #:
          </label>
          <input
            id="tamper-seq"
            type="number"
            min={1}
            style={{ width: '5rem' }}
            value={tamperSeq}
            onChange={(e) => setTamperSeq(e.target.value)}
            disabled={busy}
          />
          <button
            type="button"
            className="danger"
            onClick={() => void handleTamper()}
            disabled={busy}
          >
            Simulate DB Tampering
          </button>
        </div>

        {checkpoint && (
          <div className="record-card mono">
            <strong>External Ed25519 Checkpoint:</strong> seq #{checkpoint.sequenceNumber} | hash{' '}
            {checkpoint.entryHash.slice(0, 16)}… | sig {checkpoint.signatureBase64.slice(0, 20)}…
          </div>
        )}

        <div
          tabIndex={0}
          role="region"
          aria-labelledby="audit-entries-caption"
          className="table-wrapper"
        >
          <table>
            <caption id="audit-entries-caption">Tenant AuditEntries ({entries.length})</caption>
            <thead>
              <tr>
                <th>Seq</th>
                <th>Action</th>
                <th>Outcome</th>
                <th>Actor Role</th>
                <th>Target</th>
                <th>Entry Hash (SHA-256)</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr key={entry.id}>
                  <td>#{entry.sequenceNumber}</td>
                  <td>
                    <span
                      className={`badge ${
                        entry.action === 'DENIED'
                          ? 'err'
                          : entry.action === 'SHRED' || entry.action === 'KEY_REVOKE'
                            ? 'warn'
                            : 'ok'
                      }`}
                    >
                      {entry.action}
                    </span>
                  </td>
                  <td>{entry.outcome}</td>
                  <td>{entry.actorRoleCapability ?? '—'}</td>
                  <td className="mono">
                    {entry.targetType}
                    {entry.targetId ? ` (${entry.targetId.slice(0, 8)}…)` : ''}
                  </td>
                  <td className="mono">{entry.entryHash.slice(0, 20)}…</td>
                  <td>{new Date(entry.createdAt).toLocaleTimeString()}</td>
                </tr>
              ))}
              {entries.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ color: 'var(--muted)' }}>
                    No AuditEntries visible for this session.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
