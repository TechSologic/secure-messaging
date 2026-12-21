import type { SafeSession } from '@techsologic/consent-key-management/client';

/** One established contact. Delivery and address discovery stay in the federation layer. */
export interface ContactMessages {
  seal(body: Uint8Array, signal?: AbortSignal): Promise<Uint8Array>;
  /** Return plaintext only after checking the pinned sender and intended recipient. */
  open(envelope: Uint8Array, signal?: AbortSignal): Promise<Uint8Array>;
}
export declare function contactMessages(session: SafeSession, contactAddress: string): Promise<ContactMessages>;
