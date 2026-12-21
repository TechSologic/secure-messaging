import type { SafeSession } from '@techsologic/consent-key-management/client';

/** The federation layer supplies routing and transport for an established contact. */
export interface MessageDelivery {
  /** Forward the completed envelope unchanged on the established route. */
  deliver(contactAddress: string, envelope: Uint8Array, signal: AbortSignal): Promise<void>;
}

export interface ContactMessages {
  /** Seal for this contact, then hand only the sealed envelope to the platform. */
  send(body: Uint8Array, delivery: MessageDelivery, signal?: AbortSignal): Promise<void>;
  seal(body: Uint8Array, signal?: AbortSignal): Promise<Uint8Array>;
  /** Return plaintext only after checking the pinned sender and intended recipient. */
  open(envelope: Uint8Array, signal?: AbortSignal): Promise<Uint8Array>;
}
export declare function contactMessages(session: SafeSession, contactAddress: string): Promise<ContactMessages>;
