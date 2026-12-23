import { randomBytes } from 'node:crypto';
import cors from '@fastify/cors';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import { aesGcmDecryptJson, aesGcmEncryptJson, type TenantVaultBundle } from '@zerotrust/sdk';
import { LocalKmsBackend } from './backends/local-kms-backend.js';
import {
  KmsKeyDisabledError,
  type KmsBackend,
  type KmsWrappedVaultEnvelope,
  type TenantIdpClaims,
  type TenantTokenVerifier,
} from './types.js';

export interface KeyAccessServiceOptions {
  backend?: KmsBackend;
  tokenVerifier: TenantTokenVerifier;
  defaultKeyUri?: string;
}

interface WrapRequestBody {
  tenantId?: string;
  keyUri?: string;
  bundle?: TenantVaultBundle;
}

interface UnwrapRequestBody {
  tenantId?: string;
  wrappedVaultBundle?: string;
}

interface KillSwitchRequestBody {
  tenantId?: string;
  keyUri?: string;
  enabled?: boolean;
}

interface RevokeMemberRequestBody {
  tenantId?: string;
  memberId?: string;
  revoked?: boolean;
}

function extractBearerToken(request: FastifyRequest): string | null {
  const header = request.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return null;
  }
  const token = header.slice('Bearer '.length).trim();
  return token.length > 0 ? token : null;
}

function buildHyokAad(tenantId: string, keyUri: string): string {
  return `hyok:v1:${tenantId}:${keyUri}`;
}

function isValidVaultBundle(bundle: unknown): bundle is TenantVaultBundle {
  if (typeof bundle !== 'object' || bundle === null) {
    return false;
  }
  const candidate = bundle as Partial<TenantVaultBundle>;
  return (
    typeof candidate.epoch === 'number' &&
    Number.isInteger(candidate.epoch) &&
    candidate.epoch >= 1 &&
    typeof candidate.vaultKeyBase64 === 'string' &&
    candidate.vaultKeyBase64.length > 0 &&
    typeof candidate.blindIndexKeyBase64 === 'string' &&
    candidate.blindIndexKeyBase64.length > 0
  );
}

export function buildKeyAccessApp(options: KeyAccessServiceOptions): FastifyInstance {
  const app = Fastify({ logger: false });
  void app.register(cors, { origin: true });

  const backend: KmsBackend = options.backend ?? new LocalKmsBackend();
  const { tokenVerifier, defaultKeyUri } = options;
  const revokedMembers = new Set<string>();
  const keyOwners = new Map<string, string>();

  async function requireTenantIdpClaims(
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<TenantIdpClaims | null> {
    const token = extractBearerToken(request);
    if (!token) {
      await reply.code(403).send({ error: 'Missing Tenant IdP bearer token' });
      return null;
    }

    const claims = await tokenVerifier.verify(token);
    if (!claims) {
      await reply.code(403).send({ error: 'Invalid or untrusted Tenant IdP token' });
      return null;
    }

    return claims;
  }

  async function requireRecordHolderForTenant(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
  ): Promise<TenantIdpClaims | null> {
    const claims = await requireTenantIdpClaims(request, reply);
    if (!claims) {
      return null;
    }
    if (claims.tenantId !== tenantId) {
      await reply.code(403).send({ error: 'Cross-Tenant key operation denied' });
      return null;
    }
    if (claims.roleCapability !== 'RecordHolder') {
      await reply.code(403).send({ error: 'RecordHolder role required for key operation' });
      return null;
    }
    if (revokedMembers.has(`${tenantId}:${claims.sub}`)) {
      await reply
        .code(403)
        .send({ error: 'Member is revoked in KeyAccessService', code: 'MEMBER_REVOKED' });
      return null;
    }
    return claims;
  }

  async function requireSecurityAdminForTenant(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
  ): Promise<TenantIdpClaims | null> {
    const claims = await requireTenantIdpClaims(request, reply);
    if (!claims) {
      return null;
    }
    if (claims.tenantId !== tenantId) {
      await reply.code(403).send({ error: 'Cross-Tenant policy operation denied' });
      return null;
    }
    if (claims.securityAdmin !== true && claims.roleCapability !== 'TenantAdmin') {
      await reply
        .code(403)
        .send({ error: 'TenantAdmin or SecurityAdmin role required for policy operation' });
      return null;
    }
    return claims;
  }

  async function assertKeyOwnedByTenant(
    keyUri: string,
    tenantId: string,
    reply: FastifyReply,
  ): Promise<boolean> {
    const existingOwner = keyOwners.get(keyUri);
    if (existingOwner && existingOwner !== tenantId) {
      await reply.code(403).send({ error: 'TenantMasterKey belongs to another Tenant' });
      return false;
    }
    if (!existingOwner) {
      keyOwners.set(keyUri, tenantId);
    }
    return true;
  }

  app.get('/health', async () => ({
    ok: true,
    backendKind: backend.kind,
  }));

  app.get('/v1/keys/status', async (request, reply) => {
    const claims = await requireTenantIdpClaims(request, reply);
    if (!claims) {
      return;
    }

    const query = request.query as { keyUri?: string; tenantId?: string };
    if (query.tenantId && query.tenantId !== claims.tenantId) {
      return reply.code(403).send({ error: 'Cross-Tenant key status request denied' });
    }

    const keyUri = query.keyUri ?? defaultKeyUri;
    if (!keyUri) {
      return reply.code(400).send({ error: 'keyUri is required' });
    }

    if (!(await assertKeyOwnedByTenant(keyUri, claims.tenantId, reply))) {
      return;
    }

    const status = await backend.getKeyStatus(keyUri);
    return reply.code(200).send(status);
  });

  app.post('/v1/wrap', async (request, reply) => {
    const body = (request.body ?? {}) as WrapRequestBody;
    const tenantId = body.tenantId;
    const keyUri = body.keyUri ?? defaultKeyUri;
    const bundle = body.bundle;

    if (!tenantId || !keyUri || !isValidVaultBundle(bundle)) {
      return reply.code(400).send({ error: 'tenantId, keyUri, and valid bundle are required' });
    }

    const claims = await requireRecordHolderForTenant(request, reply, tenantId);
    if (!claims) {
      return;
    }

    if (!(await assertKeyOwnedByTenant(keyUri, tenantId, reply))) {
      return;
    }

    try {
      const ephemeralKey = new Uint8Array(randomBytes(32));
      const aad = buildHyokAad(tenantId, keyUri);
      const { ciphertextBase64, ivBase64 } = await aesGcmEncryptJson(bundle, ephemeralKey, aad);
      const wrappedEphemeralKey = await backend.wrapKey(keyUri, ephemeralKey);

      const envelope: KmsWrappedVaultEnvelope = {
        v: 1,
        alg: backend.wrapAlgorithm,
        keyUri,
        tenantId,
        encryptedKey: Buffer.from(wrappedEphemeralKey).toString('base64'),
        iv: ivBase64,
        ciphertext: ciphertextBase64,
      };

      return reply.code(200).send({
        wrappedVaultBundle: JSON.stringify(envelope),
        keyUri,
        alg: envelope.alg,
      });
    } catch (err) {
      if (err instanceof KmsKeyDisabledError) {
        return reply.code(403).send({ error: err.message, code: err.code });
      }
      throw err;
    }
  });

  app.post('/v1/unwrap', async (request, reply) => {
    const body = (request.body ?? {}) as UnwrapRequestBody;
    const tenantId = body.tenantId;
    const wrappedVaultBundle = body.wrappedVaultBundle;

    if (!tenantId || typeof wrappedVaultBundle !== 'string' || wrappedVaultBundle.length === 0) {
      return reply.code(400).send({ error: 'tenantId and wrappedVaultBundle are required' });
    }

    const claims = await requireRecordHolderForTenant(request, reply, tenantId);
    if (!claims) {
      return;
    }

    let envelope: KmsWrappedVaultEnvelope;
    try {
      envelope = JSON.parse(wrappedVaultBundle) as KmsWrappedVaultEnvelope;
    } catch {
      return reply.code(400).send({ error: 'Malformed wrappedVaultBundle envelope' });
    }

    if (
      envelope.v !== 1 ||
      (envelope.alg !== 'LOCAL-KMS-RSA-OAEP-256+AES-256-GCM' &&
        envelope.alg !== 'AZURE-KV-RSA-OAEP-256+AES-256-GCM') ||
      typeof envelope.keyUri !== 'string' ||
      typeof envelope.tenantId !== 'string' ||
      typeof envelope.encryptedKey !== 'string' ||
      typeof envelope.iv !== 'string' ||
      typeof envelope.ciphertext !== 'string'
    ) {
      return reply.code(400).send({ error: 'Unsupported wrappedVaultBundle format' });
    }

    if (envelope.tenantId !== tenantId) {
      return reply.code(403).send({ error: 'Envelope Tenant binding mismatch' });
    }

    if (!(await assertKeyOwnedByTenant(envelope.keyUri, tenantId, reply))) {
      return;
    }

    try {
      const encryptedKeyBytes = new Uint8Array(Buffer.from(envelope.encryptedKey, 'base64'));
      const ephemeralKey = await backend.unwrapKey(envelope.keyUri, encryptedKeyBytes);
      const aad = buildHyokAad(tenantId, envelope.keyUri);
      const bundle = await aesGcmDecryptJson<TenantVaultBundle>(
        envelope.ciphertext,
        envelope.iv,
        ephemeralKey,
        aad,
      );

      return reply.code(200).send({ bundle });
    } catch (err) {
      if (err instanceof KmsKeyDisabledError) {
        return reply.code(403).send({ error: err.message, code: err.code });
      }
      return reply.code(403).send({ error: 'Failed to unwrap Tenant Vault Bundle' });
    }
  });

  app.post('/v1/policy/kill-switch', async (request, reply) => {
    const body = (request.body ?? {}) as KillSwitchRequestBody;
    const tenantId = body.tenantId;
    const keyUri = body.keyUri ?? defaultKeyUri;
    const enabled = body.enabled;

    if (!tenantId || !keyUri || typeof enabled !== 'boolean') {
      return reply.code(400).send({ error: 'tenantId, keyUri, and boolean enabled are required' });
    }

    const claims = await requireSecurityAdminForTenant(request, reply, tenantId);
    if (!claims) {
      return;
    }

    if (!(await assertKeyOwnedByTenant(keyUri, tenantId, reply))) {
      return;
    }

    const status = await backend.setKeyEnabled(keyUri, enabled);
    return reply.code(200).send({ ...status, tenantId });
  });

  app.post('/v1/policy/revoke-member', async (request, reply) => {
    const body = (request.body ?? {}) as RevokeMemberRequestBody;
    const tenantId = body.tenantId;
    const memberId = body.memberId;
    const revoked = body.revoked ?? true;

    if (!tenantId || !memberId || typeof revoked !== 'boolean') {
      return reply.code(400).send({ error: 'tenantId and memberId are required' });
    }

    const claims = await requireSecurityAdminForTenant(request, reply, tenantId);
    if (!claims) {
      return;
    }

    const key = `${tenantId}:${memberId}`;
    if (revoked) {
      revokedMembers.add(key);
    } else {
      revokedMembers.delete(key);
    }

    return reply.code(200).send({ tenantId, memberId, revoked });
  });

  return app;
}
