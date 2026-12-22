import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt);
const KEY_LENGTH = 64;

export async function hashAuthKey(authKeyBase64: string): Promise<string> {
  const salt = randomBytes(16).toString('base64');
  const derived = (await scryptAsync(authKeyBase64, salt, KEY_LENGTH)) as Buffer;
  return `scrypt:v1:${salt}:${derived.toString('base64')}`;
}

export async function verifyAuthKey(
  authKeyBase64: string,
  storedHash: string,
): Promise<boolean> {
  const parts = storedHash.split(':');
  if (parts.length !== 4 || parts[0] !== 'scrypt' || parts[1] !== 'v1') {
    return false;
  }
  const salt = parts[2]!;
  const expected = Buffer.from(parts[3]!, 'base64');
  const actual = (await scryptAsync(authKeyBase64, salt, KEY_LENGTH)) as Buffer;
  if (actual.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(actual, expected);
}
