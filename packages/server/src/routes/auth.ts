import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { signAuthToken } from '../auth/jwt.js';
import { verifyAuthKey } from '../auth/password.js';
import type { LookupMemberRow } from '../types.js';

interface AuthSaltBody {
  email: string;
}

interface AuthLoginBody {
  email: string;
  authKeyBase64: string;
}

async function lookupActiveMember(appPool: Pool, email: string): Promise<LookupMemberRow | null> {
  const { rows } = await appPool.query<LookupMemberRow>(
    'SELECT * FROM lookup_member_for_auth($1)',
    [email],
  );
  const member = rows[0];
  if (!member || !member.active) {
    return null;
  }
  return member;
}

export function registerAuthRoutes(
  app: FastifyInstance,
  appPool: Pool,
  jwtSecret: string,
): void {
  app.post<{ Body: AuthSaltBody }>('/auth/salt', async (request, reply) => {
    const email = request.body?.email?.trim();
    if (!email) {
      return reply.code(400).send({ error: 'Email is required' });
    }
    const member = await lookupActiveMember(appPool, email);
    if (!member) {
      return reply.code(404).send({ error: 'Member not found' });
    }
    return reply.send({ kdfSaltBase64: member.kdf_salt });
  });

  app.post<{ Body: AuthLoginBody }>('/auth/login', async (request, reply) => {
    const email = request.body?.email?.trim();
    const authKeyBase64 = request.body?.authKeyBase64;
    if (!email || !authKeyBase64) {
      return reply.code(400).send({ error: 'Email and authKeyBase64 are required' });
    }

    const member = await lookupActiveMember(appPool, email);
    if (!member) {
      return reply.code(401).send({ error: 'Invalid credentials' });
    }

    const valid = await verifyAuthKey(authKeyBase64, member.auth_hash);
    if (!valid) {
      return reply.code(401).send({ error: 'Invalid credentials' });
    }

    const token = signAuthToken(
      {
        sub: member.member_id,
        tenantId: member.tenant_id,
        email: email.toLowerCase(),
        roleCapability: member.role_capability,
      },
      jwtSecret,
    );

    return reply.send({
      token,
      member: {
        id: member.member_id,
        tenantId: member.tenant_id,
        email: email.toLowerCase(),
        roleId: member.role_id,
        roleCapability: member.role_capability,
        roleDisplayName: member.role_display_name,
        publicKey: member.public_key,
        active: member.active,
      },
      encryptedPrivateKeyBase64: member.encrypted_private_key,
      privateKeyIvBase64: member.private_key_iv,
    });
  });
}
