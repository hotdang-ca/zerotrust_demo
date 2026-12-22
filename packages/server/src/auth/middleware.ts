import type { FastifyReply, FastifyRequest } from 'fastify';
import { verifyAuthToken, type AuthTokenPayload } from './jwt.js';

export function authenticateRequest(
  request: FastifyRequest,
  reply: FastifyReply,
  jwtSecret: string,
): AuthTokenPayload | null {
  const header = request.headers.authorization;
  if (!header?.startsWith('Bearer ')) {
    void reply.code(401).send({ error: 'Missing bearer token' });
    return null;
  }
  const token = header.slice('Bearer '.length);
  const payload = verifyAuthToken(token, jwtSecret);
  if (!payload) {
    void reply.code(401).send({ error: 'Invalid or expired token' });
    return null;
  }
  return payload;
}
