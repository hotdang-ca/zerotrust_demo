import { useEffect, useState } from 'react';
import { ZeroTrustClient, type KeyProviderKind, type RecoveryShare } from '@zerotrust/sdk';
import { AuditLogViewer } from './components/AuditLogViewer.js';
import { HealthRecordWorkbench } from './components/HealthRecordWorkbench.js';
import { RoleKeyManagementPanel } from './components/RoleKeyManagementPanel.js';
import { TenantMemberSwitcher } from './components/TenantMemberSwitcher.js';
import { formatError } from './formatError.js';
import { mintDemoTenantIdpToken } from './hyokDemoAuth.js';
import type { DemoSeedManifest } from './types.js';

type ActiveTab = 'records' | 'keys' | 'audit';

const API_BASE_URL = (import.meta.env.VITE_API_URL as string | undefined) ?? '/api';
const KMS_BASE_URL = (import.meta.env.VITE_KMS_URL as string | undefined) ?? '/kms';
const DEFAULT_DEMO_TENANT_IDP_SECRET = 'dev-tenant-idp-secret-separate-from-vendor';

export function App() {
  const [manifest, setManifest] = useState<DemoSeedManifest | null>(null);
  const [sharesByTenant, setSharesByTenant] = useState<Record<string, RecoveryShare[]>>({});
  const [client, setClient] = useState<ZeroTrustClient | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('records');
  const [activeRoleDisplayName, setActiveRoleDisplayName] = useState<string>('');
  const [activeKeyProviderKind, setActiveKeyProviderKind] =
    useState<KeyProviderKind>('client-asymmetric');
  const [activeKmsKeyUri, setActiveKmsKeyUri] = useState<string | null>(null);
  const [currentEpoch, setCurrentEpoch] = useState<number | null>(null);
  const [rotationRequired, setRotationRequired] = useState<boolean>(false);
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [loading, setLoading] = useState(false);
  const [banner, setBanner] = useState<{ message: string; kind: 'success' | 'error' } | null>(null);

  function showStatus(message: string, kind: 'success' | 'error') {
    setBanner({ message, kind });
  }

  async function refreshSessionMetadata(
    activeClient: ZeroTrustClient,
    seedData: DemoSeedManifest | null = manifest,
  ): Promise<KeyProviderKind> {
    const matchedSeed = seedData?.tenants.find(
      (t) => t.id === activeClient.session.member.tenantId,
    );

    try {
      const roles = await activeClient.listRoles();
      const myRole = roles.find((r) => r.capability === activeClient.session.member.roleCapability);
      setActiveRoleDisplayName(myRole?.displayName ?? activeClient.session.member.roleDisplayName);
    } catch {
      setActiveRoleDisplayName(activeClient.session.member.roleDisplayName);
    }

    if (activeClient.session.member.roleCapability === 'TenantManager') {
      const fallbackKind = matchedSeed?.keyProviderKind ?? 'client-asymmetric';
      setCurrentEpoch(null);
      setRotationRequired(false);
      setActiveKeyProviderKind(fallbackKind);
      setActiveKmsKeyUri(matchedSeed?.kmsKeyUri ?? null);
      return fallbackKind;
    }

    try {
      const view = await activeClient.getVendorDbView();
      setCurrentEpoch(view.tenant.currentVaultEpoch);
      setRotationRequired(view.tenant.rotationRequired);
      setActiveKeyProviderKind(view.tenant.keyProviderKind);
      setActiveKmsKeyUri(view.tenant.kmsKeyUri);
      return view.tenant.keyProviderKind;
    } catch {
      const fallbackKind = matchedSeed?.keyProviderKind ?? 'client-asymmetric';
      setCurrentEpoch(null);
      setRotationRequired(false);
      setActiveKeyProviderKind(fallbackKind);
      setActiveKmsKeyUri(matchedSeed?.kmsKeyUri ?? null);
      return fallbackKind;
    }
  }

  async function handleLogin(
    email: string,
    password: string,
    seedData: DemoSeedManifest | null = manifest,
  ) {
    setLoading(true);
    setBanner(null);
    try {
      const baseClient = await ZeroTrustClient.login(API_BASE_URL, email, password);
      const matchedSeed = seedData?.tenants.find(
        (t) => t.id === baseClient.session.member.tenantId,
      );
      const idpSecret = matchedSeed?.demoTenantIdpSecret ?? DEFAULT_DEMO_TENANT_IDP_SECRET;
      const member = baseClient.session.member;

      const nextClient = new ZeroTrustClient(API_BASE_URL, baseClient.session, {
        kmsEndpointOverride: KMS_BASE_URL,
        tenantIdpToken: () =>
          mintDemoTenantIdpToken(
            {
              sub: member.id,
              tenantId: member.tenantId,
              email: member.email,
              roleCapability: member.roleCapability,
            },
            idpSecret,
          ),
      });

      setClient(nextClient);
      const resolvedKind = await refreshSessionMetadata(nextClient, seedData);
      const modeLabel =
        resolvedKind === 'tenant-kms' ? 'HYOK: KeyAccessService' : 'Client Asymmetric + Shamir';
      showStatus(
        `Signed in as ${member.email} (${member.roleCapability}, ${modeLabel}).`,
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
          await handleLogin(firstMember.email, firstMember.password, data);
        }
      } catch {
        // Seed manifest not present yet; user can sign in manually
      }
    })();
  }, []);

  const activeTenantId = client?.session.member.tenantId ?? '';
  const activeTenantSeed = manifest?.tenants.find((t) => t.id === activeTenantId) ?? null;
  const knownShares = sharesByTenant[activeTenantId] ?? [];
  const activeIdpSecret = activeTenantSeed?.demoTenantIdpSecret ?? DEFAULT_DEMO_TENANT_IDP_SECRET;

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
            2-of-3 Custodian recovery, Azure Key Vault HYOK, and tamper-evident Ed25519 audit
            checkpoints.
          </p>
        </div>
        <span className="badge ok">Zero-Knowledge SDK Active</span>
      </header>

      <TenantMemberSwitcher
        manifest={manifest}
        activeClient={client}
        activeTenantSeed={activeTenantSeed}
        activeKeyProviderKind={activeKeyProviderKind}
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
                keyProviderKind={activeKeyProviderKind}
                kmsBaseUrl={KMS_BASE_URL}
                kmsKeyUri={activeKmsKeyUri ?? activeTenantSeed?.kmsKeyUri ?? null}
                demoTenantIdpSecret={activeIdpSecret}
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
            Run <code>npm run dev:kms</code> and <code>npm run seed</code> to populate Acme Corp,
            Globex Corp, and Maple Health Authority (HYOK), or sign in manually above.
          </p>
        </section>
      )}
    </div>
  );
}
