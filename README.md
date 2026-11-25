# edge-secure-token

Zero-dependency WebCrypto JWT suite for Cloudflare Workers, Edge, and Node.js with field-level claims encryption and constant-time-style signature comparison.

[![npm version](https://img.shields.io/npm/v/edge-secure-token.svg)](https://www.npmjs.com/package/edge-secure-token)
[![npm downloads](https://img.shields.io/npm/dw/edge-secure-token.svg)](https://www.npmjs.com/package/edge-secure-token)
[![CI](https://github.com/takao-dev/edge-secure-token/actions/workflows/ci.yml/badge.svg)](https://github.com/takao-dev/edge-secure-token/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/takao-dev/edge-secure-token/branch/main/graph/badge.svg)](https://codecov.io/gh/takao-dev/edge-secure-token)
[![CodeQL](https://github.com/takao-dev/edge-secure-token/actions/workflows/codeql.yml/badge.svg)](https://github.com/takao-dev/edge-secure-token/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)]()
[![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue.svg)]()

## Security compatibility and migration

- Encrypted claims now use the `enc_gcm_v2` format with HKDF-SHA-256. Tokens containing encrypted claims in the earlier `enc_gcm` format cannot be decrypted by this version. Reissue affected tokens before upgrading, or require users to sign in again; do not add a legacy decryption fallback. Claim-encryption secrets must contain at least 32 UTF-8 bytes.
- Token expiration has no clock tolerance by default. Set `clockTolerance` explicitly only when a measured clock difference requires it.
- Refresh-token rotation requires `RevocationStore.consume` to atomically consume each token. Add this operation to custom stores before using rotation; a non-atomic check-then-set is unsafe.

---

## Features

- **Zero Runtime Dependencies**: Built directly on native WebCrypto `SubtleCrypto`.
- **Signature Comparison**: Uses a constant-time-style byte comparison helper; JavaScript runtimes do not guarantee end-to-end constant-time execution.
- **Strict "alg: none" Defense**: Structurally prohibits unsigned tokens and algorithm confusion.
- **Field-Level Claims Encryption**: Encrypt specific sensitive claims with AES-256-GCM while keeping the rest of the payload readable.
- **Universal Multi-Runtime Compatibility**: Runs seamlessly on Cloudflare Workers, Node.js 18+, Deno, Bun, and browser runtimes.

---

## Usage

### 1. Basic Token Signing and Verification

```typescript
import { signToken, verifyToken } from 'edge-secure-token';

// Node.js example. In Workers, read the equivalent Env secret binding.
// Generate at least 32 random bytes and store them in the runtime's secret store.
const secret = process.env.JWT_SECRET;
if (!secret || new TextEncoder().encode(secret).length < 32) {
  throw new Error('JWT_SECRET must be configured with at least 32 bytes');
}

// Sign token
const token = await signToken({ userId: 'u_123', role: 'admin' }, secret, {
  expiresIn: 3600, // 1 hour
  issuer: 'https://auth.example.com',
  audience: 'https://api.example.com',
});

// Verify token
const payload = await verifyToken(token, secret, {
  issuer: 'https://auth.example.com',
  audience: 'https://api.example.com',
});
console.log(payload.userId); // 'u_123'
```

Generate a value with a cryptographically secure random generator (for example, `openssl rand -base64 32`) and store it as `JWT_SECRET` in the runtime's secret store.

### 2. Field-Level Claims Encryption

```typescript
const token = await signToken(
  {
    publicName: 'Alice',
    privateEmail: 'alice@internal.corp',
  },
  jwtSecret,
  {
    encryptClaims: ['privateEmail'],
    claimEncryptionSecret: aesSecret,
  }
);

// Decrypting transparently during verification
const verified = await verifyToken(token, jwtSecret, {
  claimEncryptionSecret: aesSecret,
});
console.log(verified.privateEmail); // 'alice@internal.corp'
```

---

## Related Edge Security Packages

Complementary zero-dependency, high-performance security modules for Edge runtimes, Cloudflare Workers, and modern Node.js:

- [wasm-crypto-hash](https://github.com/takao-dev/wasm-crypto-hash): Ultra-fast WebAssembly & WebCrypto cryptographic suite (SHA-2/3, BLAKE3, PQC, Argon2, TOTP, BIP-39).
- [edge-rate-limiter](https://github.com/takao-dev/edge-rate-limiter): Zero-dependency sliding-window & token-bucket rate limiter with Zero-PII keyed hashing.
- [edge-session-crypto](https://github.com/takao-dev/edge-session-crypto): Stateless encrypted cookie session manager with AES-GCM and key rotation.
- [zero-pii-redactor](https://github.com/takao-dev/zero-pii-redactor): High-speed, ReDoS-free PII redactor, tokenizer, and pseudonymizer for logs and AI prompts.
- [webcrypto-secure-storage](https://github.com/takao-dev/webcrypto-secure-storage): Tamper-evident authenticated key-value storage with AES-GCM & HMAC.
- [edge-audit-crypto](https://github.com/takao-dev/edge-audit-crypto): Tamper-evident cryptographic append-only audit trail logging.

---

## License

SPDX-License-Identifier: MIT
Copyright (c) 2026 takao-dev
