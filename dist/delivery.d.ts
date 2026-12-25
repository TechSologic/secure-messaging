import { type Header } from './wire.js';
import type { Destination, PreparedMessage, Publication } from './types.js';
interface MessageKeys {
    readonly headerKey: CryptoKey;
    readonly attachmentKey: CryptoKey;
    readonly composite: Uint8Array;
}
export declare function prepareSignedStream(header: Header, destination: Destination, keys: MessageKeys, parent: AbortSignal, sign: (signal: AbortSignal) => Promise<string | undefined>): PreparedMessage;
export declare function prepare(header: Header, destination: Destination, kind: Publication['kind'], keys: MessageKeys, parent?: AbortSignal, replyAddressHash?: string): Promise<PreparedMessage>;
export {};
