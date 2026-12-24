import type { RoleCapability } from '@zerotrust/sdk';
import type { KmsKeyStatusView } from './types.js';

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function encodeJsonBase64Url(obj: unknown): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

export async function mintDemoTenantIdpToken(
  claims: {
    sub: string;
    tenantId: string;
    email?: string;
    roleCapability?: RoleCapability;
    securityAdmin?: boolean;
  },
  secret: string,
  ttlSeconds = 3600,
): Promise<string> {
  const header = encodeJsonBase64Url({ alg: 'HS256', typ: 'JWT' });
  const body = encodeJsonBase64Url({
    ...claims,
    exp: Math.floor(Date.now() / 1000) + ttlSeconds,
  });
  const signingInput = `${header}.${body}`;

  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuffer = await globalThis.crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(signingInput),
  );
  const signature = toBase64Url(new Uint8Array(sigBuffer));
  return `${signingInput}.${signature}`;
}

export async function fetchKmsKeyStatus(
  kmsBaseUrl: string,
  keyUri: string,
  tenantId: string,
  tenantIdpToken: string,
): Promise<KmsKeyStatusView> {
  const params = new URLSearchParams({ keyUri, tenantId });
  const res = await fetch(`${kmsBaseUrl}/v1/keys/status?${params.toString()}`, {
    method: 'GET',
    headers: {
      authorization: `Bearer ${tenantIdpToken}`,
    },
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`KeyAccessService status failed (${res.status}): ${text}`);
  }
  return (await res.json()) as KmsKeyStatusView;
}

export async function toggleKmsKillSwitch(
  kmsBaseUrl: string,
  keyUri: string,
  tenantId: string,
  enabled: boolean,
  securityAdminToken: string,
): Promise<KmsKeyStatusView> {
  const res = await fetch(`${kmsBaseUrl}/v1/policy/kill-switch`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${securityAdminToken}`,
    },
    body: JSON.stringify({ tenantId, keyUri, enabled }),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`KeyAccessService kill-switch failed (${res.status}): ${text}`);
  }
  return (await res.json()) as KmsKeyStatusView;
}
