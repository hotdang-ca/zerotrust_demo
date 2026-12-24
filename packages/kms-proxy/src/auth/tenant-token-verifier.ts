import {
  createHmac,
  createPublicKey,
  createVerify,
  timingSafeEqual,
  type JsonWebKey as NodeJsonWebKey,
} from 'node:crypto';
import type { RoleCapability } from '@zerotrust/sdk';
import type { TenantIdpClaims, TenantTokenVerifier } from '../types.js';

const VALID_ROLE_CAPABILITIES = new Set<RoleCapability>([
  'RecordHolder',
  'TenantAdmin',
  'TenantManager',
]);

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecode(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

function isRoleCapability(value: unknown): value is RoleCapability {
  return typeof value === 'string' && VALID_ROLE_CAPABILITIES.has(value as RoleCapability);
}

interface ParsedJwtParts {
  headerPart: string;
  bodyPart: string;
  signaturePart: string;
  header: { alg?: unknown; kid?: unknown };
}

function parseJwtParts(token: string): ParsedJwtParts | null {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return null;
  }
  const [headerPart, bodyPart, signaturePart] = parts;
  if (!headerPart || !bodyPart || !signaturePart) {
    return null;
  }
  try {
    const header = JSON.parse(base64UrlDecode(headerPart)) as { alg?: unknown; kid?: unknown };
    return { headerPart, bodyPart, signaturePart, header };
  } catch {
    return null;
  }
}

export function signTenantIdpToken(
  payload: Omit<TenantIdpClaims, 'exp'>,
  secret: string,
  ttlSeconds = 3600,
): string {
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const fullPayload: TenantIdpClaims = {
    ...payload,
    exp: Math.floor(Date.now() / 1000) + ttlSeconds,
  };
  const body = base64UrlEncode(JSON.stringify(fullPayload));
  const signature = createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${signature}`;
}

export class LocalTenantIdpVerifier implements TenantTokenVerifier {
  private readonly secret: string;
  private readonly expectedIssuer?: string;
  private readonly expectedAudience?: string;

  constructor(
    secret: string,
    options?: {
      issuer?: string;
      audience?: string;
    },
  ) {
    this.secret = secret;
    this.expectedIssuer = options?.issuer;
    this.expectedAudience = options?.audience;
  }

  async verify(token: string): Promise<TenantIdpClaims | null> {
    const parsedJwt = parseJwtParts(token);
    if (!parsedJwt || parsedJwt.header.alg !== 'HS256') {
      return null;
    }

    const { headerPart, bodyPart, signaturePart } = parsedJwt;
    const expectedSig = createHmac('sha256', this.secret)
      .update(`${headerPart}.${bodyPart}`)
      .digest('base64url');
    const sigBuf = Buffer.from(signaturePart);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length || !timingSafeEqual(sigBuf, expectedBuf)) {
      return null;
    }

    try {
      const parsed = JSON.parse(base64UrlDecode(bodyPart)) as Partial<TenantIdpClaims>;
      const hasRole = isRoleCapability(parsed.roleCapability);
      const isSecAdmin = parsed.securityAdmin === true;

      if (
        typeof parsed.sub !== 'string' ||
        parsed.sub.length === 0 ||
        typeof parsed.tenantId !== 'string' ||
        parsed.tenantId.length === 0 ||
        (!hasRole && !isSecAdmin) ||
        typeof parsed.exp !== 'number' ||
        parsed.exp < Math.floor(Date.now() / 1000)
      ) {
        return null;
      }

      if (this.expectedIssuer !== undefined && parsed.iss !== this.expectedIssuer) {
        return null;
      }
      if (this.expectedAudience !== undefined && parsed.aud !== this.expectedAudience) {
        return null;
      }

      return {
        sub: parsed.sub,
        tenantId: parsed.tenantId,
        email: typeof parsed.email === 'string' ? parsed.email : undefined,
        roleCapability: hasRole ? parsed.roleCapability : undefined,
        securityAdmin: isSecAdmin,
        iss: typeof parsed.iss === 'string' ? parsed.iss : undefined,
        aud: typeof parsed.aud === 'string' ? parsed.aud : undefined,
        exp: parsed.exp,
      };
    } catch {
      return null;
    }
  }
}

export interface JwkKey extends NodeJsonWebKey {
  kid?: string;
  kty?: string;
  use?: string;
  alg?: string;
}

export type EntraEntitlement = RoleCapability | 'SecurityAdmin';

export interface EntraIdJwksVerifierOptions {
  issuer: string;
  audience: string;
  jwksUri: string;
  /** Maps an Entra ID `tid` claim to a platform Tenant ID when `tenantId` is not present in the token. */
  tenantIdMap?: Record<string, string>;
  /** Maps Entra ID `groups` claim values (e.g. group GUIDs) to platform roles or `SecurityAdmin`. */
  groupRoleMap?: Record<string, EntraEntitlement>;
  fetchFn?: typeof fetch;
  cacheTtlMs?: number;
}

interface EntraJwtPayload {
  sub?: unknown;
  oid?: unknown;
  tid?: unknown;
  tenantId?: unknown;
  preferred_username?: unknown;
  email?: unknown;
  roles?: unknown;
  groups?: unknown;
  roleCapability?: unknown;
  iss?: unknown;
  aud?: unknown;
  exp?: unknown;
  nbf?: unknown;
}

export class EntraIdJwksVerifier implements TenantTokenVerifier {
  private readonly issuer: string;
  private readonly audience: string;
  private readonly jwksUri: string;
  private readonly tenantIdMap: Record<string, string>;
  private readonly groupRoleMap: Record<string, EntraEntitlement>;
  private readonly fetchFn: typeof fetch;
  private readonly cacheTtlMs: number;
  private cachedKeys: JwkKey[] | null = null;
  private cacheExpiresAt = 0;

  constructor(options: EntraIdJwksVerifierOptions) {
    this.issuer = options.issuer;
    this.audience = options.audience;
    this.jwksUri = options.jwksUri;
    this.tenantIdMap = options.tenantIdMap ?? {};
    this.groupRoleMap = options.groupRoleMap ?? {};
    this.fetchFn = options.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
    this.cacheTtlMs = options.cacheTtlMs ?? 5 * 60 * 1000;
  }

  private async getKeys(forceRefresh = false): Promise<JwkKey[]> {
    if (!forceRefresh && this.cachedKeys && Date.now() < this.cacheExpiresAt) {
      return this.cachedKeys;
    }

    const res = await this.fetchFn(this.jwksUri);
    if (!res.ok) {
      throw new Error(`Failed to fetch Entra ID JWKS (${res.status})`);
    }
    const body = (await res.json()) as { keys?: JwkKey[] };
    this.cachedKeys = Array.isArray(body.keys) ? body.keys : [];
    this.cacheExpiresAt = Date.now() + this.cacheTtlMs;
    return this.cachedKeys;
  }

  async verify(token: string): Promise<TenantIdpClaims | null> {
    const parsedJwt = parseJwtParts(token);
    if (!parsedJwt || parsedJwt.header.alg !== 'RS256') {
      return null;
    }

    const { headerPart, bodyPart, signaturePart, header } = parsedJwt;
    let keys: JwkKey[];
    try {
      keys = await this.getKeys(false);
    } catch {
      return null;
    }

    let matchingKey =
      typeof header.kid === 'string'
        ? keys.find((key) => key.kid === header.kid)
        : keys.length === 1
          ? keys[0]
          : undefined;

    if (!matchingKey && typeof header.kid === 'string') {
      try {
        keys = await this.getKeys(true);
        matchingKey = keys.find((key) => key.kid === header.kid);
      } catch {
        return null;
      }
    }

    if (!matchingKey) {
      return null;
    }

    try {
      const publicKey = createPublicKey({ key: matchingKey, format: 'jwk' });
      const verifier = createVerify('RSA-SHA256');
      verifier.update(`${headerPart}.${bodyPart}`);
      verifier.end();
      const validSig = verifier.verify(publicKey, Buffer.from(signaturePart, 'base64url'));
      if (!validSig) {
        return null;
      }
    } catch {
      return null;
    }

    try {
      const payload = JSON.parse(base64UrlDecode(bodyPart)) as EntraJwtPayload;
      const now = Math.floor(Date.now() / 1000);
      if (typeof payload.exp !== 'number' || payload.exp < now) {
        return null;
      }
      if (typeof payload.nbf === 'number' && payload.nbf > now) {
        return null;
      }
      if (payload.iss !== this.issuer) {
        return null;
      }
      const audMatches =
        payload.aud === this.audience ||
        (Array.isArray(payload.aud) && payload.aud.includes(this.audience));
      if (!audMatches) {
        return null;
      }

      const sub =
        typeof payload.oid === 'string' && payload.oid.length > 0
          ? payload.oid
          : typeof payload.sub === 'string' && payload.sub.length > 0
            ? payload.sub
            : null;
      if (!sub) {
        return null;
      }

      const rawTid = typeof payload.tid === 'string' ? payload.tid : undefined;
      const tenantId =
        typeof payload.tenantId === 'string' && payload.tenantId.length > 0
          ? payload.tenantId
          : rawTid !== undefined
            ? (this.tenantIdMap[rawTid] ?? rawTid)
            : null;
      if (!tenantId) {
        return null;
      }

      const entitlements = new Set<string>();
      if (Array.isArray(payload.roles)) {
        for (const role of payload.roles) {
          if (typeof role === 'string') {
            entitlements.add(role);
          }
        }
      }
      if (Array.isArray(payload.groups)) {
        for (const group of payload.groups) {
          if (typeof group === 'string') {
            const mapped = this.groupRoleMap[group];
            entitlements.add(mapped ?? group);
          }
        }
      }

      let roleCapability: RoleCapability | undefined;
      if (isRoleCapability(payload.roleCapability)) {
        roleCapability = payload.roleCapability;
      } else if (entitlements.has('RecordHolder')) {
        roleCapability = 'RecordHolder';
      } else if (entitlements.has('TenantAdmin')) {
        roleCapability = 'TenantAdmin';
      } else if (entitlements.has('TenantManager')) {
        roleCapability = 'TenantManager';
      }

      const securityAdmin = entitlements.has('SecurityAdmin') || roleCapability === 'TenantAdmin';

      if (!roleCapability && !securityAdmin) {
        return null;
      }

      const email =
        typeof payload.email === 'string'
          ? payload.email
          : typeof payload.preferred_username === 'string'
            ? payload.preferred_username
            : undefined;

      return {
        sub,
        tenantId,
        email,
        roleCapability,
        securityAdmin,
        iss: this.issuer,
        aud: this.audience,
        exp: payload.exp,
      };
    } catch {
      return null;
    }
  }
}
