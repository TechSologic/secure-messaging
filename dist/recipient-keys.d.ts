import { type Payload } from './crypto.js';
import type { MailboxOptions } from './platform-types.js';
interface KeyRequest {
    readonly recipientHash: string | undefined;
    readonly composite: Uint8Array;
    readonly usage: 'inbox' | 'portable' | 'attachment';
}
/** Select only by authenticated content. Only return the corresponding payload key. */
export declare function selectRecipientKey<T>(options: MailboxOptions, request: KeyRequest, signal: AbortSignal, authenticate: (key: CryptoKey) => Promise<{
    value: T;
    payload: Payload;
} | undefined>): Promise<{
    key: CryptoKey;
    owner: {
        address: string;
        publicKey: Uint8Array<ArrayBuffer>;
    } | undefined;
    verified: T;
    recipientKeyFingerprint: string | undefined;
}>;
export {};
