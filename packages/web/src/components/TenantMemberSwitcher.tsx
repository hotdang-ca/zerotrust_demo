import { useState, type FormEvent } from 'react';
import type { KeyProviderKind, MemberSummary, ZeroTrustClient } from '@zerotrust/sdk';
import type { DemoSeedManifest, SeededTenantManifest } from '../types.js';

interface TenantMemberSwitcherProps {
  manifest: DemoSeedManifest | null;
  activeClient: ZeroTrustClient | null;
  activeTenantSeed: SeededTenantManifest | null;
  activeKeyProviderKind: KeyProviderKind;
  activeRoleDisplayName: string;
  currentEpoch: number | null;
  rotationRequired: boolean;
  onLogin: (email: string, password: string) => Promise<void>;
  loading: boolean;
}

export function TenantMemberSwitcher({
  manifest,
  activeClient,
  activeTenantSeed,
  activeKeyProviderKind,
  activeRoleDisplayName,
  currentEpoch,
  rotationRequired,
  onLogin,
  loading,
}: TenantMemberSwitcherProps) {
  const [selectedTenantId, setSelectedTenantId] = useState<string>(
    activeTenantSeed?.id ?? manifest?.tenants[0]?.id ?? '',
  );
  const [manualEmail, setManualEmail] = useState('');
  const [manualPassword, setManualPassword] = useState('');

  const effectiveTenantId =
    selectedTenantId || activeTenantSeed?.id || manifest?.tenants[0]?.id || '';
  const selectedTenant =
    manifest?.tenants.find((t) => t.id === effectiveTenantId) ?? manifest?.tenants[0] ?? null;

  const activeMember: MemberSummary | null = activeClient?.session.member ?? null;

  async function handleManualSubmit(event: FormEvent) {
    event.preventDefault();
    if (!manualEmail.trim() || !manualPassword) return;
    await onLogin(manualEmail.trim(), manualPassword);
  }

  return (
    <section className="card stack" aria-label="Tenant and Member Switcher">
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '1.05rem' }}>Tenant &amp; Member Switcher</h2>
          {activeMember ? (
            <div className="row" style={{ marginTop: '0.35rem' }}>
              <span className="badge">{activeTenantSeed?.name ?? activeMember.tenantId}</span>
              <span className={`badge ${activeKeyProviderKind === 'tenant-kms' ? 'ok' : ''}`}>
                {activeKeyProviderKind === 'tenant-kms'
                  ? 'HYOK: KeyAccessService'
                  : 'Client Asymmetric + Shamir'}
              </span>
              <strong>{activeMember.email}</strong>
              <span className="badge ok">
                {activeRoleDisplayName} ({activeMember.roleCapability})
              </span>
              {currentEpoch !== null && <span className="badge">Vault Epoch v{currentEpoch}</span>}
              {rotationRequired && <span className="badge warn">Rotation Required</span>}
            </div>
          ) : (
            <p className="subtitle">Select a seeded Member or sign in with credentials below.</p>
          )}
        </div>

        {manifest && manifest.tenants.length > 0 && (
          <div className="row">
            <label htmlFor="tenant-select" style={{ fontWeight: 600, fontSize: '0.875rem' }}>
              Tenant:
            </label>
            <select
              id="tenant-select"
              value={selectedTenant?.id ?? ''}
              onChange={(e) => setSelectedTenantId(e.target.value)}
              disabled={loading}
            >
              {manifest.tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.keyProviderKind === 'tenant-kms' ? 'HYOK' : 'Asymmetric'})
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {selectedTenant && (
        <div className="row">
          {selectedTenant.members.map((m) => {
            const isCurrent = activeMember?.email === m.email;
            return (
              <button
                key={m.email}
                type="button"
                className={isCurrent ? 'primary' : undefined}
                disabled={loading}
                onClick={() => void onLogin(m.email, m.password)}
              >
                {m.roleCapability}: {m.email}
              </button>
            );
          })}
        </div>
      )}

      <details>
        <summary style={{ cursor: 'pointer', fontSize: '0.875rem', color: 'var(--muted)' }}>
          Sign in manually as any Member (e.g., newly provisioned RecordHolder)
        </summary>
        <form
          onSubmit={(e) => void handleManualSubmit(e)}
          className="row"
          style={{ marginTop: '0.5rem' }}
        >
          <input
            type="email"
            placeholder="member@tenant.test"
            value={manualEmail}
            onChange={(e) => setManualEmail(e.target.value)}
            required
          />
          <input
            type="password"
            placeholder="Password"
            value={manualPassword}
            onChange={(e) => setManualPassword(e.target.value)}
            required
          />
          <button type="submit" disabled={loading}>
            Sign In
          </button>
        </form>
      </details>
    </section>
  );
}
