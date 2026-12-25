import type { Command, FileInfo } from './types.js';
import type { MailboxOptions } from './platform-types.js';
export interface FileHeader extends FileInfo {
    iv: string;
    encryptedLen: number;
    /** Sender-signed SHA-256 of the plaintext in a portable file. */
    digest?: string;
    /** Signed streams use an ordered digest per plaintext part, including the final short part. */
    partSize?: number;
    partDigests?: readonly string[];
    managedArchiveAccess?: unknown;
}
export interface Header {
    subject: string;
    message: string;
    msgType: 'RECORD' | 'CHECKBOX' | 'SPACE_TRANSFER' | 'C2' | 'SPACE_SHARE';
    sender?: string;
    timestamp: number;
    /** Intended inbox; authenticated by the sender signature. */
    recipientHash?: string;
    /** Intended recipient encryption key; authenticated by the sender signature. */
    recipientKeyFingerprint?: string;
    replyProof?: string;
    attachments: FileHeader[];
    signature?: string;
    kid?: number;
    senderValidationKey?: string;
    cmd?: string;
    spaceTransfer?: {
        password?: string;
    };
    sharedSpaceInvite?: unknown;
    nodeReport?: {
        version: number;
        key: string;
        signature: string;
    };
}
export declare function parseCommand(json: string): Command;
export declare function checkText(subject: string, body: string): void;
export declare function checkMetadata(files: readonly FileInfo[]): void;
export declare function checkUploadLimits(header: Header): void;
export declare function frame(header: Header, key: CryptoKey, composite: Uint8Array, inline?: Uint8Array[]): Promise<Uint8Array<ArrayBuffer>>;
export declare function inboxFrame(encoded: string): {
    payload: Uint8Array<ArrayBufferLike>;
    iv: Uint8Array<ArrayBufferLike>;
    ciphertext: Uint8Array<ArrayBufferLike>;
    composite: Uint8Array<ArrayBufferLike>;
};
export declare function parseFrame(bytes: Uint8Array, portable: boolean): {
    payload: Uint8Array<ArrayBufferLike>;
    iv: Uint8Array<ArrayBufferLike>;
    ciphertext: Uint8Array<ArrayBufferLike>;
    composite: Uint8Array<ArrayBufferLike>;
};
export declare function openFrame(options: MailboxOptions, input: ReturnType<typeof parseFrame>, recipientHash: string | undefined, signal: AbortSignal): Promise<{
    key: CryptoKey;
    owner: {
        address: string;
        publicKey: Uint8Array<ArrayBuffer>;
    } | undefined;
    header: Header;
}>;
/** Convert whole-file framing without opening or serializing the signed header. */
export declare function combine(header: Uint8Array, files: readonly Uint8Array[]): Uint8Array<ArrayBuffer>;
export declare function separate(bytes: Uint8Array, sizes: readonly number[]): {
    header: Uint8Array<ArrayBuffer>;
    attachments: Uint8Array<ArrayBuffer>[];
};
