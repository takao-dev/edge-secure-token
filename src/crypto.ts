import { toBase64Url, fromBase64Url, utf8Encode, utf8Decode, timingSafeEqual } from './base64url.js';

export function getWebCrypto(): Crypto {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto?.subtle) {
    return globalThis.crypto;
  }
  throw new Error('WebCrypto SubtleCrypto is not available in this environment');
}

export type SupportedAlgorithm =
  | 'HS256'
  | 'HS384'
  | 'HS512'
  | 'ES256'
  | 'ES384'
  | 'ES512'
  | 'Ed25519';

export async function importSignKey(
  alg: SupportedAlgorithm,
  key: string | CryptoKey
): Promise<CryptoKey> {
  if (typeof key !== 'string') {
    const expectedCurve: Record<string, string> = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521' };
    const compatible = alg.startsWith('HS')
      ? key.algorithm.name === 'HMAC' && (key.algorithm as HmacKeyAlgorithm).hash.name === `SHA-${alg.slice(2)}`
      : alg.startsWith('ES')
        ? key.algorithm.name === 'ECDSA' && (key.algorithm as EcKeyAlgorithm).namedCurve === expectedCurve[alg]
        : alg === 'Ed25519' && key.algorithm.name === 'Ed25519';
    if (!compatible) throw new Error(`CryptoKey algorithm does not match ${alg}`);
    return key;
  }

  const crypto = getWebCrypto();
  if (alg.startsWith('HS')) {
    const hash = `SHA-${alg.slice(2)}`;
    return crypto.subtle.importKey(
      'raw',
      utf8Encode(key) as unknown as BufferSource,
      { name: 'HMAC', hash: { name: hash } },
      false,
      ['sign', 'verify']
    );
  }

  throw new Error(`String keys are supported for HMAC (HS256/384/512). For ${alg}, provide a CryptoKey.`);
}

export async function signData(
  alg: SupportedAlgorithm,
  key: CryptoKey,
  data: Uint8Array
): Promise<Uint8Array> {
  const crypto = getWebCrypto();
  let signature: ArrayBuffer;

  if (alg.startsWith('HS')) {
    signature = await crypto.subtle.sign('HMAC', key, data as unknown as BufferSource);
  } else if (alg.startsWith('ES')) {
    const hash = `SHA-${alg.slice(2)}`;
    signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: { name: hash } },
      key,
      data as unknown as BufferSource
    );
  } else if (alg === 'Ed25519') {
    signature = await crypto.subtle.sign('Ed25519', key, data as unknown as BufferSource);
  } else {
    throw new Error(`Unsupported signing algorithm: ${alg}`);
  }

  return new Uint8Array(signature);
}

export async function verifyData(
  alg: SupportedAlgorithm,
  key: CryptoKey,
  signature: Uint8Array,
  data: Uint8Array
): Promise<boolean> {
  const crypto = getWebCrypto();

  if (alg.startsWith('HS')) {
    // For HMAC, compute expected signature and use constant-time comparison
    const expected = await signData(alg, key, data);
    return timingSafeEqual(expected, signature);
  }

  if (alg.startsWith('ES')) {
    const hash = `SHA-${alg.slice(2)}`;
    return crypto.subtle.verify(
      { name: 'ECDSA', hash: { name: hash } },
      key,
      signature as unknown as BufferSource,
      data as unknown as BufferSource
    );
  }

  if (alg === 'Ed25519') {
    return crypto.subtle.verify(
      'Ed25519',
      key,
      signature as unknown as BufferSource,
      data as unknown as BufferSource
    );
  }

  return false;
}

/**
 * Encrypt specific claims within a payload using AES-256-GCM.
 */
export async function encryptClaims(
  payload: Record<string, any>,
  claimsToEncrypt: string[],
  secret: string
): Promise<Record<string, any>> {
  if (!Array.isArray(claimsToEncrypt) || claimsToEncrypt.some((claim) => typeof claim !== 'string' || !claim || claim === '_enc' || ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti'].includes(claim))) {
    throw new Error('Encrypted claims must be non-empty, non-reserved claim names');
  }
  if (Object.hasOwn(payload, '_enc')) throw new Error('The _enc claim is reserved');
  const crypto = getWebCrypto();
  const key = await deriveClaimKey(secret, ['encrypt']);

  const result = { ...payload };
  const encryptedSet = new Set(claimsToEncrypt.filter((claim) => Object.hasOwn(payload, claim)));

  for (const claim of encryptedSet) {
    {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const plaintext = utf8Encode(JSON.stringify(payload[claim]));
      const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv as unknown as BufferSource },
        key,
        plaintext as unknown as BufferSource
      );

      result[claim] = `enc_gcm_v2.${toBase64Url(iv)}.${toBase64Url(new Uint8Array(ciphertext))}`;
    }
  }

  result._enc = Array.from(encryptedSet);
  return result;
}

/**
 * Decrypt previously encrypted claims in a payload.
 */
export async function decryptClaims(
  payload: Record<string, any>,
  secret: string
): Promise<Record<string, any>> {
  if (!Array.isArray(payload._enc)) {
    return payload;
  }

  const crypto = getWebCrypto();
  const key = await deriveClaimKey(secret, ['decrypt']);

  const result = { ...payload };

  for (const claim of payload._enc) {
    if (typeof claim !== 'string' || claim === '_enc' || !Object.hasOwn(result, claim)) {
      throw new Error('Malformed encrypted-claims list');
    }
    const val = result[claim];
    if (typeof val === 'string' && val.startsWith('enc_gcm_v2.')) {
      const parts = val.split('.');
      if (parts.length !== 3) throw new Error('Malformed encrypted claim');
      const [, ivB64, cipherB64] = parts;
      const iv = fromBase64Url(ivB64);
      const ciphertext = fromBase64Url(cipherB64);
      if (iv.length !== 12 || ciphertext.length < 16) throw new Error('Invalid encrypted claim lengths');

      const decrypted = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv as unknown as BufferSource },
        key,
        ciphertext as unknown as BufferSource
      );

      result[claim] = JSON.parse(utf8Decode(new Uint8Array(decrypted)));
    } else {
      throw new Error('Unsupported encrypted claim format; reissue tokens using enc_gcm_v2');
    }
  }

  delete result._enc;
  return result;
}

async function deriveClaimKey(secret: string, usages: KeyUsage[]): Promise<CryptoKey> {
  const crypto = getWebCrypto();
  const secretBytes = utf8Encode(secret);
  if (secretBytes.length < 32) throw new Error('Claim-encryption secret must contain at least 32 UTF-8 bytes');
  const baseKey = await crypto.subtle.importKey('raw', secretBytes as unknown as BufferSource, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({
    name: 'HKDF', hash: 'SHA-256',
    salt: utf8Encode('edge-secure-token:claims:v2') as unknown as BufferSource,
    info: utf8Encode('AES-256-GCM') as unknown as BufferSource,
  }, baseKey, { name: 'AES-GCM', length: 256 }, false, usages);
}
