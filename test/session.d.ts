// Compile-only snapshot of the peer type. Excluded from package exports.
declare const liveSession: unique symbol;
export interface ConsentSession {
  readonly [liveSession]: true;
  /** Aborted on close, expiry, replacement or revocation. */
  readonly closed: AbortSignal;
  /** Idempotent. Local access ends synchronously, even when offline. */
  close(): void;
}
