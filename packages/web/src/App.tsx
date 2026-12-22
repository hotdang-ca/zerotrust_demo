import { useEffect, useState } from 'react';
import { ZeroTrustClient, type RecoveryShare } from '@zerotrust/sdk';
import { AuditLogViewer } from './components/AuditLogViewer.js';
import { HealthRecordWorkbench } from './components/HealthRecordWorkbench.js';
import { RoleKeyManagementPanel } from './components/RoleKeyManagementPanel.js';
import { TenantMemberSwitcher } from './components/TenantMemberSwitcher.js';
import { formatError } from './formatError.js';
import type { DemoSeedManifest } from './types.js';

type ActiveTab = 'records' | 'keys' | 'audit';

const API_BASE_URL = (import.meta.env.VITE_API_URL as string | undefined) ?? '/api';

export function App() {
  const [manifest, setManifest] = useState<DemoSeedManifest | null>(null);
  const [sharesByTenant, setSharesByTenant] = useState<Record<string, RecoveryShare[]>>({});
  const [client, setClient] = useState<ZeroTrustClient | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('records');
  const [activeRoleDisplayName, setActiveRoleDisplayName] = useState<string>('');
  const [currentEpoch, setCurrentEpoch] = useState<number | null>(null);
  const [rotationRequired, setRotationRequired] = useState<boolean>(false);
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [loading, setLoading] = useState(false);
  const [banner, setBanner] = useState<{ message: string; kind: 'success' | 'error' } | null>(null);

  function showStatus(message: string, kind: 'success' | 'error') {
    setBanner({ message, kind });
  }

  async function refreshSessionMetadata(activeClient: ZeroTrustClient) {
    try {
      const roles = await activeClient.listRoles();
      const myRole = roles.find((r) => r.capability === activeClient.session.member.roleCapability);
      setActiveRoleDisplayName(myRole?.displayName ?? activeClient.session.member.roleDisplayName);
    } catch {
      setActiveRoleDisplayName(activeClient.session.member.roleDisplayName);
    }

    if (activeClient.session.member.roleCapability === 'TenantManager') {
      setCurrentEpoch(null);
      setRotationRequired(false);
      return;
    }

    try {
      const view = await activeClient.getVendorDbView();
      setCurrentEpoch(view.tenant.currentVaultEpoch);
      setRotationRequired(view.tenant.rotationRequired);
    } catch {
      setCurrentEpoch(null);
      setRotationRequired(false);
    }
  }

  async function handleLogin(email: string, password: string) {
    setLoading(true);
    setBanner(null);
    try {
      const nextClient = await ZeroTrustClient.login(API_BASE_URL, email, password);
      setClient(nextClient);
      await refreshSessionMetadata(nextClient);
      showStatus(
        `Signed in as ${nextClient.session.member.email} (${nextClient.session.member.roleCapability}). Private key unlocked locally.`,
        'success',
      );
    } catch (err) {
      showStatus(`Sign-in failed: ${formatError(err)}`, 'error');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void (async () => {
      try {
        const resp = await fetch('/demo-seed.json');
        if (!resp.ok) return;
        const data = (await resp.json()) as DemoSeedManifest;
        setManifest(data);
        setSharesByTenant(Object.fromEntries(data.tenants.map((t) => [t.id, t.recoveryShares])));
        const firstMember = data.tenants[0]?.members[0];
        if (firstMember) {
          await handleLogin(firstMember.email, firstMember.password);
        }
      } catch {
        // Seed manifest not present yet; user can sign in manually
      }
    })();
  }, []);

  const activeTenantId = client?.session.member.tenantId ?? '';
  const activeTenantSeed = manifest?.tenants.find((t) => t.id === activeTenantId) ?? null;
  const knownShares = sharesByTenant[activeTenantId] ?? [];

  function handleMutated() {
    setRefreshNonce((n) => n + 1);
    if (client) {
      void refreshSessionMetadata(client);
    }
  }

  return (
    <div className="app-shell">
      <header className="app-header">
        <div>
          <h1>Zero-Trust Employee Health Platform — Workbench</h1>
          <p className="subtitle">
            Client-side WebCrypto envelope encryption, HMAC blind indexing, separation of duties,
            2-of-3 Custodian recovery, and tamper-evident Ed25519 audit checkpoints.
          </p>
        </div>
        <span className="badge ok">Zero-Knowledge SDK Active</span>
      </header>

      <TenantMemberSwitcher
        manifest={manifest}
        activeClient={client}
        activeTenantSeed={activeTenantSeed}
        activeRoleDisplayName={activeRoleDisplayName}
        currentEpoch={currentEpoch}
        rotationRequired={rotationRequired}
        onLogin={handleLogin}
        loading={loading}
      />

      {banner && (
        <div role="status" className={`banner ${banner.kind}`}>
          {banner.message}
        </div>
      )}

      {client ? (
        <main className="stack">
          <div className="tablist" role="tablist" aria-label="Workbench sections">
            <button
              type="button"
              role="tab"
              id="tab-records"
              aria-selected={activeTab === 'records'}
              onClick={() => setActiveTab('records')}
            >
              HealthRecord Workbench &amp; Vendor DB View
            </button>
            <button
              type="button"
              role="tab"
              id="tab-keys"
              aria-selected={activeTab === 'keys'}
              onClick={() => setActiveTab('keys')}
            >
              Role &amp; Key Management
            </button>
            <button
              type="button"
              role="tab"
              id="tab-audit"
              aria-selected={activeTab === 'audit'}
              onClick={() => setActiveTab('audit')}
            >
              Tamper-Evident Audit Log
            </button>
          </div>

          <div role="tabpanel" aria-labelledby="tab-records" hidden={activeTab !== 'records'}>
            {activeTab === 'records' && (
              <HealthRecordWorkbench
                client={client}
                refreshNonce={refreshNonce}
                onMutated={handleMutated}
                onStatus={showStatus}
              />
            )}
          </div>

          <div role="tabpanel" aria-labelledby="tab-keys" hidden={activeTab !== 'keys'}>
            {activeTab === 'keys' && (
              <RoleKeyManagementPanel
                client={client}
                knownShares={knownShares}
                onSharesUpdated={(shares) =>
                  setSharesByTenant((prev) => ({ ...prev, [activeTenantId]: shares }))
                }
                refreshNonce={refreshNonce}
                onMutated={handleMutated}
                onStatus={showStatus}
              />
            )}
          </div>

          <div role="tabpanel" aria-labelledby="tab-audit" hidden={activeTab !== 'audit'}>
            {activeTab === 'audit' && (
              <AuditLogViewer client={client} refreshNonce={refreshNonce} onStatus={showStatus} />
            )}
          </div>
        </main>
      ) : (
        <section className="card">
          <p style={{ margin: 0 }}>
            Run <code>npm run seed</code> to populate Acme Corp and Globex Corp, or sign in manually
            above.
          </p>
        </section>
      )}
    </div>
  );
}
