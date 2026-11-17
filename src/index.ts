/**
 * edge-secure-token: Zero-dependency, WebCrypto-native, timing-safe JWT and token suite.
 * Built for Cloudflare Workers, Edge, and Node.js with field-level claims encryption and revocation.
 */

export * from './base64url.js';
export * from './crypto.js';
export * from './revocation.js';

import {
  toBase64Url,
  fromBase64Url,
  utf8Encode,
  utf8Decode,
} from './base64url.js';
import {
  SupportedAlgorithm,
  importSignKey,
  signData,
  verifyData,
  encryptClaims,
  decryptClaims,
  getWebCrypto,
} from './crypto.js';
import type { RevocationStore } from './revocation.js';

export interface TokenSignOptions {
  /** Signature algorithm. Defaults to 'HS256'. */
  alg?: SupportedAlgorithm;
  /** Key ID (kid) header parameter. Must be alphanumeric (plus hyphen/underscore). */
  kid?: string;
  /** Token lifetime in seconds (sets exp claim). */
  expiresIn?: number;
  /** Issuer claim (iss). */
  issuer?: string;
  /** Audience claim (aud). */
  audience?: string | string[];
  /** Subject claim (sub). */
  subject?: string;
  /** JWT ID (jti) claim. Defaults to cryptographically generated UUID/random ID. */
  jti?: string;
  /** Specific claims to encrypt with AES-GCM for field-level privacy. */
  encryptClaims?: string[];
  /** Secret used to encrypt specific claims. */
  claimEncryptionSecret?: string;
}

export interface TokenVerifyOptions {
  /** Expected algorithm. If specified, rejects tokens signed with another algorithm. */
  algorithm?: SupportedAlgorithm;
  /** Expected issuer (iss). */
  issuer?: string;
  /** Expected audience (aud). */
  audience?: string;
  /** Allowed clock drift in seconds. Defaults to 0s. */
  clockTolerance?: number;
  /** Optional revocation store to check for blacklisted jti tokens. */
  revocationStore?: RevocationStore;
  /** Secret used to decrypt field-level encrypted claims. */
  claimEncryptionSecret?: string;
}

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  jti: string;
  expiresIn: number;
}

const KID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;
const ALLOWED_ALGORITHMS = new Set<SupportedAlgorithm>(['HS256', 'HS384', 'HS512', 'ES256', 'ES384', 'ES512', 'Ed25519']);
const REGISTERED_CLAIMS = new Set(['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti']);

function generateSecureId(): string {
  const bytes = getWebCrypto().getRandomValues(new Uint8Array(16));
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Sign an arbitrary payload into a secure compact token (header.payload.signature).
 */
export async function signToken(
  payload: Record<string, any>,
  key: string | CryptoKey,
  options: TokenSignOptions = {}
): Promise<string> {
  const alg = options.alg ?? 'HS256';
  if (!ALLOWED_ALGORITHMS.has(alg)) throw new Error('Unsupported signature algorithm');
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('Token payload must be an object');
  if (Object.hasOwn(payload, '_enc')) throw new Error('The _enc claim is reserved');

  if (options.kid) {
    if (!KID_REGEX.test(options.kid)) {
      throw new Error('Invalid Key ID (kid): must be 1-64 alphanumeric, hyphen, or underscore characters');
    }
  }

  const header: Record<string, any> = {
    typ: 'JWT',
    alg,
  };
  if (options.kid) {
    header.kid = options.kid;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const jti = options.jti ?? generateSecureId();
  if (typeof jti !== 'string' || jti.length === 0 || jti.length > 256) throw new Error('jti must be a non-empty string of at most 256 characters');

  if (options.expiresIn !== undefined && (!Number.isFinite(options.expiresIn) || options.expiresIn <= 0)) {
    throw new Error('expiresIn must be a positive finite number');
  }
  if (options.encryptClaims?.some((claim) => REGISTERED_CLAIMS.has(claim) || claim === '_enc')) {
    throw new Error('Registered and reserved claims cannot be encrypted');
  }

  let finalPayload: Record<string, any> = { ...payload };

  if (typeof options.expiresIn === 'number') {
    finalPayload.exp = nowSec + options.expiresIn;
  }
  if (options.issuer) {
    finalPayload.iss = options.issuer;
  }
  if (options.audience) {
    finalPayload.aud = options.audience;
  }
  if (options.subject) {
    finalPayload.sub = options.subject;
  }
  finalPayload.iat = nowSec;
  finalPayload.jti = jti;

  // Field-level claims encryption
  if (options.encryptClaims && options.encryptClaims.length > 0) {
    if (!options.claimEncryptionSecret) {
      throw new Error('claimEncryptionSecret is required when encryptClaims is specified');
    }
    finalPayload = await encryptClaims(finalPayload, options.encryptClaims, options.claimEncryptionSecret);
  }

  const encodedHeader = toBase64Url(utf8Encode(JSON.stringify(header)));
  const encodedPayload = toBase64Url(utf8Encode(JSON.stringify(finalPayload)));
  const signingInput = utf8Encode(`${encodedHeader}.${encodedPayload}`);

  const cryptoKey = await importSignKey(alg, key);
  const signatureBytes = await signData(alg, cryptoKey, signingInput);
  const encodedSignature = toBase64Url(signatureBytes);

  return `${encodedHeader}.${encodedPayload}.${encodedSignature}`;
}

/**
 * Verify and decode a token, verifying signature, expiration, issuer, audience, and revocation.
 */
export async function verifyToken<T = Record<string, any>>(
  token: string,
  key: string | CryptoKey,
  options: TokenVerifyOptions = {}
): Promise<T> {
  if (typeof token !== 'string' || !token) {
    throw new Error('Token must be a non-empty string');
  }
  if (token.length > 1_048_576) throw new Error('Token exceeds the maximum supported size');

  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed token structure; expected header.payload.signature');
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  let header: { typ?: string; alg?: string; kid?: string };
  let payload: Record<string, any>;
  let signature: Uint8Array;

  try {
    header = JSON.parse(utf8Decode(fromBase64Url(headerB64)));
    payload = JSON.parse(utf8Decode(fromBase64Url(payloadB64)));
    signature = fromBase64Url(signatureB64);
  } catch {
    throw new Error('Malformed base64url or JSON in token');
  }

  if (!header || typeof header !== 'object' || Array.isArray(header)) throw new Error('Malformed token header');
  const alg = header.alg as SupportedAlgorithm;
  if (typeof alg !== 'string' || !ALLOWED_ALGORITHMS.has(alg)) {
    throw new Error('Unsupported or malformed token header');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('Token payload must be an object');

  if (header.kid !== undefined && (typeof header.kid !== 'string' || !KID_REGEX.test(header.kid))) {
    throw new Error('Malicious Key ID (kid) detected');
  }

  if (options.algorithm && options.algorithm !== alg) {
    throw new Error(`Algorithm mismatch: expected ${options.algorithm}, got ${alg}`);
  }

  const signingInput = utf8Encode(`${headerB64}.${payloadB64}`);
  const cryptoKey = await importSignKey(alg, key);
  const isValid = await verifyData(alg, cryptoKey, signature, signingInput);

  if (!isValid) {
    throw new Error('Invalid token signature');
  }

  // Validate time claims
  const nowSec = Math.floor(Date.now() / 1000);
  const tolerance = options.clockTolerance ?? 0;
  if (!Number.isFinite(tolerance) || tolerance < 0) throw new Error('clockTolerance must be a non-negative finite number');

  // Field encryption is opt-in and never applies to registered authorization claims.
  if (Object.hasOwn(payload, '_enc')) {
    if (!Array.isArray(payload._enc) || payload._enc.some((claim: unknown) => typeof claim !== 'string' || claim === '_enc' || REGISTERED_CLAIMS.has(claim))) {
      throw new Error('Malformed or unsafe encrypted-claims list');
    }
    if (!options.claimEncryptionSecret) throw new Error('claimEncryptionSecret is required to verify encrypted claims');
    payload = await decryptClaims(payload, options.claimEncryptionSecret);
  }

  for (const claim of ['exp', 'nbf', 'iat'] as const) {
    if (Object.hasOwn(payload, claim) && (typeof payload[claim] !== 'number' || !Number.isFinite(payload[claim]))) {
      throw new Error(`Invalid ${claim} claim`);
    }
  }
  if (Object.hasOwn(payload, 'jti') && (typeof payload.jti !== 'string' || payload.jti.length === 0 || payload.jti.length > 256)) throw new Error('Invalid jti claim');
  if (Object.hasOwn(payload, 'iss') && typeof payload.iss !== 'string') throw new Error('Invalid iss claim');
  if (Object.hasOwn(payload, 'sub') && typeof payload.sub !== 'string') throw new Error('Invalid sub claim');
  if (Object.hasOwn(payload, 'aud') && typeof payload.aud !== 'string' && !(Array.isArray(payload.aud) && payload.aud.every((v: unknown) => typeof v === 'string'))) throw new Error('Invalid aud claim');

  if (typeof payload.exp === 'number' && nowSec - tolerance >= payload.exp) {
    throw new Error('Token has expired');
  }
  if (typeof payload.nbf === 'number' && nowSec + tolerance < payload.nbf) {
    throw new Error('Token is not active yet (nbf)');
  }

  // Validate issuer & audience
  if (options.issuer && payload.iss !== options.issuer) {
    throw new Error(`Issuer mismatch: expected ${options.issuer}, got ${payload.iss}`);
  }
  if (options.audience) {
    const aud = payload.aud;
    const audMatches = Array.isArray(aud) ? aud.includes(options.audience) : aud === options.audience;
    if (!audMatches) {
      throw new Error(`Audience mismatch: expected ${options.audience}`);
    }
  }

  // Check revocation store
  if (options.revocationStore && payload.jti) {
    const isRevoked = await options.revocationStore.isRevoked(payload.jti);
    if (isRevoked) {
      throw new Error('Token has been revoked');
    }
  }

  return payload as T;
}

/**
 * Issue a dual Access Token (short-lived) + Refresh Token (long-lived, one-time) pair.
 */
export async function issueTokenPair(
  payload: Record<string, any>,
  key: string | CryptoKey,
  options: {
    accessTtl?: number;
    refreshTtl?: number;
    issuer?: string;
    audience?: string;
  } = {}
): Promise<TokenPair> {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('Token-pair payload must be an object');
  const accessTtl = options.accessTtl ?? 900; // 15 mins
  const refreshTtl = options.refreshTtl ?? 604800; // 7 days

  for (const ttl of [accessTtl, refreshTtl]) if (!Number.isFinite(ttl) || ttl <= 0) throw new Error('Token TTLs must be positive finite numbers');
  const jti = generateSecureId();

  const accessToken = await signToken(
    { ...payload, token_type: 'access' },
    key,
    {
      expiresIn: accessTtl,
      issuer: options.issuer,
      audience: options.audience,
      jti,
    }
  );

  const refreshToken = await signToken(
    { ...payload, token_type: 'refresh' },
    key,
    {
      expiresIn: refreshTtl,
      issuer: options.issuer,
      audience: options.audience,
      jti: `rf_${jti}`,
    }
  );

  return {
    accessToken,
    refreshToken,
    jti,
    expiresIn: accessTtl,
  };
}

/**
 * Rotate an existing token pair using a valid refresh token.
 * Prevents replay attacks by immediately revoking the used refresh token JTI.
 */
export async function rotateTokenPair(
  oldRefreshToken: string,
  key: string | CryptoKey,
  revocationStore: RevocationStore,
  options: {
    accessTtl?: number;
    refreshTtl?: number;
    issuer?: string;
    audience?: string;
    clockTolerance?: number;
  } = {}
): Promise<TokenPair> {
  const verified = await verifyToken<{ jti: string; token_type: string; exp: number }>(
    oldRefreshToken,
    key,
    {
      issuer: options.issuer,
      audience: options.audience,
      revocationStore,
      clockTolerance: options.clockTolerance ?? 0,
    }
  );

  if (verified.token_type !== 'refresh') {
    throw new Error('Invalid token type; expected refresh token');
  }

  if (!Number.isFinite(verified.exp) || typeof verified.jti !== 'string' || verified.jti.length === 0) {
    throw new Error('Refresh token is missing valid exp or jti claims');
  }
  if (typeof revocationStore.consume !== 'function') {
    throw new Error('Atomic token consumption is required to rotate refresh tokens');
  }
  const consumed = await revocationStore.consume(verified.jti, verified.exp + (options.clockTolerance ?? 0));
  if (!consumed) throw new Error('Refresh token has already been consumed');

  // Issue new pair
  const { jti, token_type, exp, iat, ...userClaims } = verified as any;
  return issueTokenPair(userClaims, key, options);
}
