import type { IncomingFile, OutgoingFile, Task } from './types.js';
import type { ArchiveBinding, AttachmentGrant, AttachmentParts, MailboxOptions, SavedAttachment, WorkerBridge } from './platform-types.js';
import { type FileHeader } from './wire.js';
export declare const wrapGrant: (material: unknown) => import("./types.js").Result<AttachmentGrant>;
export declare function grantData(grant: AttachmentGrant): unknown;
export declare function readGrant(file: IncomingFile): import("./types.js").Result<unknown>;
export declare function archiveInfo(file: OutgoingFile): import("./types.js").Result<{
    key: string;
    iv: string;
    addr: string;
    v: 2;
}>;
export declare function multipartInfo(file: OutgoingFile): import("./types.js").Result<{
    key: string;
    iv: string;
    fileSize: number;
}>;
export declare function writer(metadata: FileHeader, index: number, key: CryptoKey, info: ArchiveBinding, closed: AbortSignal, signed: boolean): OutgoingFile;
/** Observe the trusted source part before its bytes are handed to the encryption worker. */
export declare function recordWorkerPart(file: OutgoingFile, index: number, plaintext: Uint8Array, signal?: AbortSignal): Task<void>;
export declare function finish(file: OutgoingFile): {
    partSize: number;
    partDigests: string[];
} | undefined;
/** Use only with the matching key, binding and manifest supplied by transferVerified. */
export declare function decryptVerifiedPart(key: CryptoKey, info: ArchiveBinding, parts: AttachmentParts, index: number, bytes: Uint8Array, signal?: AbortSignal): Task<Uint8Array>;
export declare function reader(metadata: FileHeader, descriptor: string, key: CryptoKey, info: ArchiveBinding, closed: AbortSignal, verified: boolean): Readonly<IncomingFile>;
export declare function attachWorker(file: IncomingFile | OutgoingFile, worker: WorkerBridge, signal?: AbortSignal): Task<void>;
export declare function reopen(options: MailboxOptions, input: SavedAttachment, worker: WorkerBridge, signal: AbortSignal): Promise<void>;
