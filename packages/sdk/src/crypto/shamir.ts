import type { RecoveryShare } from '../types.js';
import { fromBase64, randomBytes, toBase64 } from './encoding.js';

// GF(256) arithmetic with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b)
function gfMul(a: number, b: number): number {
  let result = 0;
  let x = a & 0xff;
  let y = b & 0xff;
  while (y > 0) {
    if ((y & 1) !== 0) {
      result ^= x;
    }
    const highBit = x & 0x80;
    x = (x << 1) & 0xff;
    if (highBit !== 0) {
      x ^= 0x1b;
    }
    y >>= 1;
  }
  return result;
}

function gfPow(base: number, exp: number): number {
  let result = 1;
  let b = base & 0xff;
  let e = exp;
  while (e > 0) {
    if ((e & 1) !== 0) {
      result = gfMul(result, b);
    }
    b = gfMul(b, b);
    e >>= 1;
  }
  return result;
}

function gfInv(a: number): number {
  if (a === 0) {
    throw new Error('Cannot invert 0 in GF(256)');
  }
  return gfPow(a, 254);
}

function evalPolynomial(coefficients: Uint8Array, x: number): number {
  let y = 0;
  for (let i = coefficients.length - 1; i >= 0; i--) {
    y = gfMul(y, x) ^ coefficients[i]!;
  }
  return y;
}

export function splitSecret(
  secret: Uint8Array,
  totalShares: number,
  threshold: number,
): RecoveryShare[] {
  if (threshold < 2 || threshold > totalShares || totalShares > 255) {
    throw new Error(`Invalid Shamir parameters: threshold=${threshold}, total=${totalShares}`);
  }
  if (secret.length === 0) {
    throw new Error('Secret must not be empty');
  }

  const shareBuffers = Array.from({ length: totalShares }, () => new Uint8Array(secret.length));

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx++) {
    const coeffs = new Uint8Array(threshold);
    coeffs[0] = secret[byteIdx]!;
    const randomCoeffs = randomBytes(threshold - 1);
    for (let c = 1; c < threshold; c++) {
      coeffs[c] = randomCoeffs[c - 1]!;
    }

    for (let shareIdx = 0; shareIdx < totalShares; shareIdx++) {
      const x = shareIdx + 1;
      shareBuffers[shareIdx]![byteIdx] = evalPolynomial(coeffs, x);
    }
  }

  return shareBuffers.map((buf, idx) => `v1:${idx + 1}:${toBase64(buf)}` as RecoveryShare);
}

export function combineShares(shares: readonly RecoveryShare[]): Uint8Array {
  if (shares.length < 2) {
    throw new Error('At least 2 RecoveryShares are required to reconstruct the secret');
  }

  const parsed = shares.map((raw) => {
    const parts = raw.split(':');
    if (parts.length !== 3 || parts[0] !== 'v1') {
      throw new Error('Invalid RecoveryShare format');
    }
    const x = Number.parseInt(parts[1]!, 10);
    if (!Number.isInteger(x) || x < 1 || x > 255) {
      throw new Error('Invalid RecoveryShare index');
    }
    return { x, y: fromBase64(parts[2]!) };
  });

  const secretLength = parsed[0]!.y.length;
  const seenX = new Set<number>();
  for (const share of parsed) {
    if (share.y.length !== secretLength) {
      throw new Error('RecoveryShare lengths do not match');
    }
    if (seenX.has(share.x)) {
      throw new Error('Duplicate RecoveryShare index provided');
    }
    seenX.add(share.x);
  }

  const secret = new Uint8Array(secretLength);
  for (let byteIdx = 0; byteIdx < secretLength; byteIdx++) {
    let acc = 0;
    for (let i = 0; i < parsed.length; i++) {
      const xi = parsed[i]!.x;
      const yi = parsed[i]!.y[byteIdx]!;
      let numerator = 1;
      let denominator = 1;
      for (let j = 0; j < parsed.length; j++) {
        if (i === j) continue;
        const xj = parsed[j]!.x;
        numerator = gfMul(numerator, xj);
        denominator = gfMul(denominator, xi ^ xj);
      }
      const lagrange = gfMul(numerator, gfInv(denominator));
      acc ^= gfMul(yi, lagrange);
    }
    secret[byteIdx] = acc;
  }

  return secret;
}
