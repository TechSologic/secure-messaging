import type { MailboxOptions } from './platform-types.js';
import type { Incoming, Opened, OpenedFile, VerifiedMessage } from './types.js';
export type Replies = WeakMap<VerifiedMessage, {
    from: string;
    to: string;
}>;
export declare function receive(options: MailboxOptions, input: Incoming, routes: Replies, signal: AbortSignal): Promise<Opened>;
export declare function readFile(options: MailboxOptions, bytes: Uint8Array, signal: AbortSignal): Promise<OpenedFile>;
