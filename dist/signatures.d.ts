import type { Directory, KeyStore } from './platform-types.js';
import type { CommandDraft } from './types.js';
import type { Header } from './wire.js';
/** Reject an unavailable or mismatched sender before handing any data to the upload adapter. */
export declare function authorizeUpload(source: CommandDraft['from'], store: KeyStore, signal: AbortSignal): Promise<undefined>;
export declare function sign(header: Header, source: CommandDraft['from'], destination: string, store: KeyStore, signal: AbortSignal): Promise<string | undefined>;
export declare function verify(header: Header, directory: Directory, signal: AbortSignal): Promise<"verification-unavailable" | "verified" | "unsigned">;
