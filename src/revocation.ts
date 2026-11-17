/**
 * Token revocation (blacklist) store for edge-secure-token.
 * Allows immediate revocation of tokens prior to their natural expiration.
 * Zero Runtime Dependencies.
 */

export interface RevocationStore {
  /** Store a revocation through expSec + clockToleranceSec, as used by the verifier. */
  revoke(jti: string, expSec: number, clockToleranceSec?: number): Promise<void> | void;
  isRevoked(jti: string): Promise<boolean> | boolean;
  /** Atomically marks a token as consumed until retainUntilSec. Required by token rotation. */
  consume?(jti: string, retainUntilSec: number): Promise<boolean> | boolean;
}

/**
 * In-memory token revocation store with automatic cleanup of expired tokens.
 */
export class MemoryRevocationStore implements RevocationStore {
  private readonly revoked = new Map<string, number>();

  revoke(jti: string, expSec: number, clockToleranceSec = 0): void {
    if (!Number.isFinite(clockToleranceSec) || clockToleranceSec < 0) throw new Error('Clock tolerance must be non-negative and finite');
    this.validate(jti, expSec + clockToleranceSec);
    this.cleanExpired();
    this.revoked.set(jti, expSec + clockToleranceSec);
  }

  consume(jti: string, retainUntilSec: number): boolean {
    this.validate(jti, retainUntilSec);
    this.cleanExpired();
    if (this.revoked.has(jti)) return false;
    this.revoked.set(jti, retainUntilSec);
    return true;
  }

  isRevoked(jti: string): boolean {
    const exp = this.revoked.get(jti);
    if (exp === undefined) return false;

    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec >= exp) {
      this.revoked.delete(jti);
      return false;
    }

    return true;
  }

  private cleanExpired(): void {
    const nowSec = Math.floor(Date.now() / 1000);
    for (const [jti, exp] of this.revoked.entries()) {
      if (nowSec >= exp) {
        this.revoked.delete(jti);
      }
    }
  }

  private validate(jti: string, retainUntilSec: number): void {
    if (typeof jti !== 'string' || jti.length === 0 || !Number.isFinite(retainUntilSec)) {
      throw new Error('A non-empty token ID and finite retention time are required');
    }
  }

  clear(): void {
    this.revoked.clear();
  }
}
