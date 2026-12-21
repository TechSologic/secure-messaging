import type { ConsentSession } from '@techsologic/consent-key-management/client';

/** The federation layer supplies routing and transport for an established contact. */
export interface MessageDelivery {
  /** Forward the completed envelope unchanged on the established route. */
  deliver(contactAddress: string, envelope: Uint8Array, signal: AbortSignal): Promise<void>;
}

/** Owns a private copy of the sealed envelope and the original recipient binding. */
export interface SealedMessage {
  /** Recheck the session and pinned route. Each attempt forwards a fresh copy of identical bytes. */
  deliver(delivery: MessageDelivery, signal?: AbortSignal): Promise<void>;
}

export interface ContactMessages {
  seal(body: Uint8Array, signal?: AbortSignal): Promise<SealedMessage>;
  /** Return plaintext only after checking the pinned sender and intended recipient. */
  open(envelope: Uint8Array, signal?: AbortSignal): Promise<Uint8Array>;
}
export declare function contactMessages(session: ConsentSession, contactAddress: string): Promise<ContactMessages>;
