export type * from './platform-types.js';
export { addressHash, generateIdentity, isActiveAddress } from './address.js';
export { sealGreeting, openGreeting } from './greeting.js';
export { wrapGrant, readGrant, multipartInfo, archiveInfo, attachWorker, recordWorkerPart, decryptVerifiedPart } from './attachments.js';
export { reopenAttachment } from './mailbox.js';
/** Reframe separately stored whole-file ciphertexts. Streamed parts have their own reader. */
export declare function combineFile(header: Uint8Array, attachments: readonly Uint8Array[]): import("./types.js").Result<Uint8Array<ArrayBuffer>>;
/** Supply the original ordered plaintext file lengths. */
export declare function detachFile(bytes: Uint8Array, sizes: readonly number[]): import("./types.js").Result<{
    header: Uint8Array<ArrayBuffer>;
    attachments: Uint8Array<ArrayBuffer>[];
}>;
