import type { AttachmentGrant } from './platform-types.js';
export type Failure = 'invalid-address' | 'key-mismatch' | 'key-unavailable' | 'invalid-message' | 'invalid-signature' | 'verification-unavailable' | 'unverified-command' | 'limit-exceeded' | 'attachment-error' | 'route-changed' | 'unavailable' | 'outcome-unknown' | 'closed' | 'cancelled';
export type Result<T> = {
    readonly ok: true;
    readonly value: T;
} | {
    readonly ok: false;
    readonly reason: Failure;
};
export type Task<T> = Promise<Result<T>>;
/** A recipient belongs to one address and one checked encryption key. */
declare const bound: unique symbol;
export interface Destination {
    readonly addressHash: string;
    readonly validationFingerprint: string;
}
export interface Recipient extends Destination {
    readonly [bound]: true;
}
export interface FileInfo {
    readonly name: string;
    readonly type: string;
    readonly size: number;
}
export interface Attachment extends FileInfo {
    /** Confidential, carried only inside the sealed header. */
    readonly access?: AttachmentGrant;
}
export interface Text {
    readonly subject: string;
    /** Serialized application content, preserved verbatim. */
    readonly body: string;
}
interface UserContent extends Text {
    readonly sender?: never;
    readonly signature?: never;
    readonly command?: never;
    readonly recipientHash?: never;
    readonly recipientKeyFingerprint?: never;
}
export interface Note extends UserContent {
    readonly kind?: 'message' | 'checklist';
    readonly attachments?: readonly Attachment[];
}
export interface Transfer extends UserContent {
    readonly kind: 'transfer';
    readonly password?: string;
    readonly attachments: readonly [Attachment];
}
export type Draft = Note | Transfer;
export interface ReplyDraft extends Note {
    readonly from?: never;
    readonly to?: never;
}
export interface Route {
    readonly from: string;
    readonly to: Recipient;
}
export interface AnonymousDraft extends UserContent {
    readonly to: Recipient;
    readonly attachments?: readonly (FileInfo & {
        readonly access?: never;
    })[];
    readonly from?: never;
    readonly kind?: 'message';
}
export interface Command {
    readonly id: number;
    readonly type: string;
    readonly data: unknown;
    readonly response: boolean;
    readonly status?: string;
}
export interface CommandDraft {
    readonly from: {
        readonly kind: 'address' | 'identity';
        readonly address: string;
    };
    readonly to: Recipient;
    readonly command: Command;
}
export interface Mailbox {
    /** Require the specified active, owned address. Missing keys fail the operation. */
    seal(draft: Route & Draft, signal?: AbortSignal): Task<PreparedMessage>;
    /** Resolve only the exact remote and local pair from this mailbox's verified message. */
    reply(original: VerifiedMessage, draft: ReplyDraft, signal?: AbortSignal): Task<PreparedMessage>;
    sealCommand(draft: CommandDraft, signal?: AbortSignal): Task<PreparedMessage>;
    open(delivery: Incoming, signal?: AbortSignal): Task<Opened>;
    /** The combined portable file has its own framing and inline attachment format. */
    sealFile(draft: Route & FileDraft, signal?: AbortSignal): Task<Uint8Array>;
    openFile(bytes: Uint8Array, signal?: AbortSignal): Task<OpenedFile>;
    close(): void;
}
export interface PreparedMessage {
    /** Upload in order, then publish. Reuse the same adapter and frozen publication on retry. */
    deliver<T>(via: Delivery<T>, signal?: AbortSignal): Task<T>;
    /** Release per-message state. Closing the owning mailbox also cancels delivery. */
    close(): void;
}
export interface Delivery<T> {
    /** Required for files. Return the serialized public archive descriptor after upload. */
    upload?(file: OutgoingFile, signal: AbortSignal): Task<string>;
    publish(message: Publication, signal: AbortSignal): Task<T>;
}
export interface OutgoingFile extends FileInfo {
    readonly index: number;
    /** Signed streams use equal parts up to 10 MiB and a possibly shorter last part. Retry the ciphertext. */
    encryptNext(plaintext: Uint8Array, signal?: AbortSignal): Task<Uint8Array>;
}
export interface Publication {
    readonly destination: Destination;
    readonly kind: 'message' | 'anonymous' | 'command';
    readonly replyAddressHash?: string;
    readonly sealedHeader: string;
    readonly descriptors: readonly string[];
}
export interface Incoming {
    /** Local inbox hash or active address supplied by the host. */
    readonly recipientHash: string;
    readonly sealedHeader: string;
    readonly descriptors: readonly string[];
}
export interface IncomingFile extends Attachment {
    readonly descriptor: string;
    /** Signed stream geometry. The final part can be shorter. */
    readonly partSize?: number;
    readonly partCount?: number;
    /** Returns only an authenticated full part. Slice a requested range after success. */
    decryptPart(index: number, bytes: Uint8Array, signal?: AbortSignal): Task<Uint8Array>;
}
interface Readable extends Text {
    readonly timestamp: number;
    readonly content: {
        readonly kind: 'message' | 'checklist';
    } | {
        readonly kind: 'transfer';
        readonly password?: string;
    };
    readonly attachments: readonly IncomingFile[];
}
declare const verified: unique symbol;
export interface VerifiedMessage extends Readable {
    readonly [verified]: true;
    readonly kind: 'verified';
    readonly sender: string;
}
export interface UnverifiedMessage extends Readable {
    readonly kind: 'unsigned' | 'verification-unavailable';
    readonly claimedSender?: string;
    /** A valid report proof identifies only the report key. */
    readonly reportFingerprint?: string;
}
export interface VerifiedCommand {
    readonly [verified]: true;
    readonly kind: 'command';
    readonly sender: string;
    readonly command: Command;
    readonly timestamp: number;
}
/** Invalid signatures fail. Unavailable command verification yields a retryable failure. */
export type Opened = VerifiedMessage | UnverifiedMessage | VerifiedCommand;
export interface FileDraft extends UserContent {
    readonly kind?: 'message' | 'checklist';
    readonly attachments?: readonly (FileInfo & {
        readonly bytes: Uint8Array;
    })[];
}
export interface OpenedFile extends Text {
    readonly kind: 'message' | 'checklist';
    readonly timestamp: number;
    readonly author: {
        readonly kind: 'verified';
        readonly sender: string;
    } | {
        readonly kind: 'unsigned' | 'verification-unavailable';
        readonly claimedSender?: string;
    };
    readonly attachments: readonly (FileInfo & {
        read(signal?: AbortSignal): Task<Uint8Array>;
    })[];
}
export {};
