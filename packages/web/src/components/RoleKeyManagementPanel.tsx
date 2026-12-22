import { useEffect, useState, type FormEvent } from 'react';
import type {
  MemberSummary,
  RecoveryShare,
  RoleCapability,
  RoleSummary,
  VaultRotationContext,
  ZeroTrustClient,
} from '@zerotrust/sdk';
import { formatError } from '../formatError.js';

interface RoleKeyManagementPanelProps {
  client: ZeroTrustClient;
  knownShares: RecoveryShare[];
  onSharesUpdated: (shares: RecoveryShare[]) => void;
  refreshNonce: number;
  onMutated: () => void;
  onStatus: (message: string, kind: 'success' | 'error') => void;
}

export function RoleKeyManagementPanel({
  client,
  knownShares,
  onSharesUpdated,
  refreshNonce,
  onMutated,
  onStatus,
}: RoleKeyManagementPanelProps) {
  const [roles, setRoles] = useState<RoleSummary[]>([]);
  const [members, setMembers] = useState<MemberSummary[]>([]);
  const [rotationContext, setRotationContext] = useState<VaultRotationContext | null>(null);
  const [roleDrafts, setRoleDrafts] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  // Create Member form
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRoleCap, setNewRoleCap] = useState<RoleCapability>('RecordHolder');

  // Custodian 2-of-3 Recovery form
  const [shareA, setShareA] = useState<string>(knownShares[0] ?? '');
  const [shareB, setShareB] = useState<string>(knownShares[1] ?? '');
  const [recoveryTargetId, setRecoveryTargetId] = useState<string>('');

  useEffect(() => {
    setShareA(knownShares[0] ?? '');
    setShareB(knownShares[1] ?? '');
  }, [knownShares]);

  async function loadAll() {
    setBusy(true);
    try {
      const [roleList, memberList] = await Promise.all([client.listRoles(), client.listMembers()]);
      setRoles(roleList);
      setMembers(memberList);
      setRoleDrafts(Object.fromEntries(roleList.map((r) => [r.id, r.displayName])));

      const activeHolders = memberList.filter(
        (m) => m.active && m.roleCapability === 'RecordHolder',
      );
      if (!activeHolders.some((h) => h.id === recoveryTargetId)) {
        setRecoveryTargetId(activeHolders[0]?.id ?? '');
      }

      if (client.session.member.roleCapability === 'RecordHolder') {
        try {
          const ctx = await client.getVaultRotationContext();
          setRotationContext(ctx);
        } catch {
          setRotationContext(null);
        }
      } else {
        setRotationContext(null);
      }
    } catch (err) {
      onStatus(formatError(err), 'error');
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void loadAll();
  }, [client, refreshNonce]);

  async function handleRenameRole(roleId: string) {
    const displayName = roleDrafts[roleId]?.trim();
    if (!displayName) return;
    setBusy(true);
    try {
      const updated = await client.renameRole(roleId, displayName);
      onStatus(
        `Renamed ${updated.capability} display name to "${updated.displayName}".`,
        'success',
      );
      onMutated();
      await loadAll();
    } catch (err) {
      onStatus(`Rename Role failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateMember(event: FormEvent) {
    event.preventDefault();
    if (!newEmail.trim() || !newPassword) return;
    setBusy(true);
    try {
      const created = await client.createMember({
        email: newEmail.trim(),
        password: newPassword,
        roleCapability: newRoleCap,
      });
      setNewEmail('');
      setNewPassword('');
      onStatus(`Provisioned ${created.roleCapability} Member ${created.email}.`, 'success');
      onMutated();
      await loadAll();
    } catch (err) {
      onStatus(`Create Member failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleAssignRole(memberId: string, roleCapability: RoleCapability) {
    setBusy(true);
    try {
      const updated = await client.assignMemberRole(memberId, roleCapability);
      onStatus(
        `Updated ${updated.email} to ${updated.roleCapability}. If revoked from RecordHolder, rotation_required is now flagged.`,
        'success',
      );
      onMutated();
      await loadAll();
    } catch (err) {
      onStatus(`Assign Role failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeactivate(memberId: string) {
    setBusy(true);
    try {
      const updated = await client.deactivateMember(memberId);
      onStatus(`Deactivated Member ${updated.email} and deleted wrapped Vault Keys.`, 'success');
      onMutated();
      await loadAll();
    } catch (err) {
      onStatus(`Deactivate failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleGrantVaultKey(memberId: string) {
    setBusy(true);
    try {
      const res = await client.grantVaultKey(memberId);
      onStatus(
        `Wrapped epoch v${res.epoch} Vault Key for RecordHolder ${memberId.slice(0, 8)}….`,
        'success',
      );
      onMutated();
      await loadAll();
    } catch (err) {
      onStatus(`Grant Vault Key failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleRotateVaultKey() {
    setBusy(true);
    try {
      const res = await client.rotateVaultKey();
      onSharesUpdated(res.recoveryShares);
      onStatus(
        `Rotated Vault Key to epoch v${res.epoch} (${res.rewrappedRecordCount} DEKs re-wrapped, ${res.recipientCount} recipients, 3 fresh Custodian RecoveryShares issued).`,
        'success',
      );
      onMutated();
      await loadAll();
    } catch (err) {
      onStatus(`Vault Key rotation failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleCustodianRecovery(event: FormEvent) {
    event.preventDefault();
    const submitted = [shareA.trim(), shareB.trim()].filter(Boolean) as RecoveryShare[];
    if (!recoveryTargetId) {
      onStatus('Select a target active RecordHolder for recovery.', 'error');
      return;
    }
    setBusy(true);
    try {
      const res = await client.recoverVaultKey({
        recoveryShares: submitted,
        targetMemberId: recoveryTargetId,
      });
      onSharesUpdated(res.recoveryShares);
      onStatus(
        `2-of-3 Custodian recovery succeeded! Rotated to epoch v${res.epoch} for RecordHolder ${res.targetMemberId.slice(0, 8)}… (${res.rewrappedRecordCount} DEKs re-wrapped; 3 new RecoveryShares issued).`,
        'success',
      );
      onMutated();
      await loadAll();
    } catch (err) {
      onStatus(`Custodian recovery failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleShredTenant() {
    setBusy(true);
    try {
      const res = await client.shredTenant();
      onStatus(
        `Full-Tenant CryptoShredding complete: destroyed ${res.destroyedVaultKeyCount} wrapped Vault Keys and shredded ${res.shreddedRecordCount} HealthRecords.`,
        'success',
      );
      onMutated();
      await loadAll();
    } catch (err) {
      onStatus(`Tenant CryptoShredding failed: ${formatError(err)}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  const activeRecordHolders = members.filter(
    (m) => m.active && m.roleCapability === 'RecordHolder',
  );

  return (
    <div className="grid-2">
      <div className="card stack">
        <h2 style={{ margin: 0 }}>Roles &amp; Members</h2>

        <div className="stack">
          <h3 style={{ margin: 0, fontSize: '0.95rem' }}>Custom Role Display Names</h3>
          {roles.map((role) => (
            <div key={role.id} className="row">
              <span className="badge" style={{ minWidth: '7.5rem', textAlign: 'center' }}>
                {role.capability}
              </span>
              <input
                aria-label={`Display name for ${role.capability}`}
                value={roleDrafts[role.id] ?? role.displayName}
                onChange={(e) => setRoleDrafts((prev) => ({ ...prev, [role.id]: e.target.value }))}
                disabled={busy}
              />
              <button type="button" disabled={busy} onClick={() => void handleRenameRole(role.id)}>
                Rename
              </button>
            </div>
          ))}
        </div>

        <form onSubmit={(e) => void handleCreateMember(e)} className="record-card stack">
          <h3 style={{ margin: 0, fontSize: '0.95rem' }}>Provision New Member (TenantAdmin)</h3>
          <div className="row">
            <input
              type="email"
              placeholder="new.counselor@acme.test"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              required
            />
            <input
              type="password"
              placeholder="Password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
            />
            <select
              value={newRoleCap}
              onChange={(e) => setNewRoleCap(e.target.value as RoleCapability)}
            >
              <option value="RecordHolder">RecordHolder</option>
              <option value="TenantAdmin">TenantAdmin</option>
              <option value="TenantManager">TenantManager</option>
            </select>
            <button type="submit" className="primary" disabled={busy}>
              Create Member
            </button>
          </div>
        </form>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby="members-table-caption"
          className="table-wrapper"
        >
          <table>
            <caption id="members-table-caption">Tenant Members ({members.length})</caption>
            <thead>
              <tr>
                <th>Email</th>
                <th>Role</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.id}>
                  <td>{m.email}</td>
                  <td>
                    {m.roleDisplayName} <span className="badge">{m.roleCapability}</span>
                  </td>
                  <td>
                    <span className={`badge ${m.active ? 'ok' : 'err'}`}>
                      {m.active ? 'Active' : 'Deactivated'}
                    </span>
                  </td>
                  <td>
                    <div className="row">
                      {m.active && m.roleCapability === 'RecordHolder' && (
                        <>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleGrantVaultKey(m.id)}
                          >
                            Grant Vault Key
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleAssignRole(m.id, 'TenantManager')}
                          >
                            Revoke (Demote)
                          </button>
                        </>
                      )}
                      {m.active && m.roleCapability !== 'RecordHolder' && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleAssignRole(m.id, 'RecordHolder')}
                        >
                          Make RecordHolder
                        </button>
                      )}
                      {m.active && m.id !== client.session.member.id && (
                        <button
                          type="button"
                          className="danger"
                          disabled={busy}
                          onClick={() => void handleDeactivate(m.id)}
                        >
                          Deactivate
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card stack">
        <h2 style={{ margin: 0 }}>Vault Key Rotation, Custodian Recovery &amp; Shredding</h2>

        <div className="record-card stack">
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <h3 style={{ margin: 0, fontSize: '0.95rem' }}>
              Vault Key Epoch Rotation (RecordHolder)
            </h3>
            {rotationContext && (
              <span className={`badge ${rotationContext.rotationRequired ? 'warn' : 'ok'}`}>
                Epoch v{rotationContext.currentEpoch} —{' '}
                {rotationContext.rotationRequired ? 'Rotation Required' : 'Up to date'}
              </span>
            )}
          </div>
          <p className="subtitle" style={{ margin: 0 }}>
            Generates Vault Key epoch v+1 client-side, wraps for active RecordHolders + new recovery
            slot, and re-wraps all non-shredded DEKs.
          </p>
          <div>
            <button
              type="button"
              className="primary"
              disabled={busy}
              onClick={() => void handleRotateVaultKey()}
            >
              Rotate Tenant Vault Key
            </button>
          </div>
        </div>

        <form onSubmit={(e) => void handleCustodianRecovery(e)} className="record-card stack">
          <h3 style={{ margin: 0, fontSize: '0.95rem' }}>
            2-of-3 Custodian Shamir Recovery (TenantAdmin or RecordHolder)
          </h3>
          {knownShares.length > 0 && (
            <div className="stack">
              <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
                Current Tenant Custodian RecoveryShares (click to pre-fill any 2-of-3 pair):
              </div>
              <div className="row">
                <button
                  type="button"
                  onClick={() => {
                    setShareA(knownShares[0] ?? '');
                    setShareB(knownShares[1] ?? '');
                  }}
                >
                  Use Shares 1 &amp; 2
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShareA(knownShares[0] ?? '');
                    setShareB(knownShares[2] ?? '');
                  }}
                >
                  Use Shares 1 &amp; 3
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShareA(knownShares[1] ?? '');
                    setShareB(knownShares[2] ?? '');
                  }}
                >
                  Use Shares 2 &amp; 3
                </button>
              </div>
            </div>
          )}

          <div className="field">
            <label htmlFor="share-a">Custodian Share A</label>
            <input
              id="share-a"
              className="mono"
              value={shareA}
              onChange={(e) => setShareA(e.target.value)}
              placeholder="v1:1:..."
            />
          </div>
          <div className="field">
            <label htmlFor="share-b">Custodian Share B (leave blank to test 1-share failure)</label>
            <input
              id="share-b"
              className="mono"
              value={shareB}
              onChange={(e) => setShareB(e.target.value)}
              placeholder="v1:2:..."
            />
          </div>
          <div className="field">
            <label htmlFor="recovery-target">Target Active RecordHolder</label>
            <select
              id="recovery-target"
              value={recoveryTargetId}
              onChange={(e) => setRecoveryTargetId(e.target.value)}
            >
              {activeRecordHolders.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.email}
                </option>
              ))}
            </select>
          </div>
          <div>
            <button type="submit" className="primary" disabled={busy || !recoveryTargetId}>
              Reconstruct &amp; Recover Vault Key
            </button>
          </div>
        </form>

        <div className="record-card stack">
          <h3 style={{ margin: 0, fontSize: '0.95rem', color: 'var(--danger)' }}>
            Full-Tenant CryptoShredding (TenantAdmin)
          </h3>
          <p className="subtitle" style={{ margin: 0 }}>
            Permanently destroys all wrapped Vault Keys (including the Custodian recovery slot) and
            all wrapped DEKs for this Tenant while keeping AuditEntries verifiable.
          </p>
          <div>
            <button
              type="button"
              className="danger"
              disabled={busy}
              onClick={() => void handleShredTenant()}
            >
              Crypto-Shred Entire Tenant
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
