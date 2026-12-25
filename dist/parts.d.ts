import type { AttachmentParts } from './platform-types.js';
export declare const archivePartSize: number;
export declare const metadataLimit: number;
export declare const isDigest: (s: unknown) => s is string;
export declare function countParts(size: number, partSize: number): number;
export declare function checkParts(file: {
    size: number;
    partSize?: number;
    partDigests?: readonly string[];
}): asserts file is AttachmentParts;
export declare function partLength(size: number, partSize: number, index: number): number;
export declare function checkPlaintext(parts: AttachmentParts, index: number, plaintext: Uint8Array): Promise<void>;
