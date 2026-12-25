import type { Destination, Recipient, Task } from './types.js';
import type { LocalKeys } from './platform-types.js';
export declare const isActiveAddress: (s: string) => boolean;
export declare function hashAddress(s: string): Promise<string>;
export declare function selector(addressOrHash: string): Promise<string>;
export declare function addressHash(s: string): Task<string>;
export declare function encryptionFingerprint(key: Uint8Array): Promise<string>;
export declare function validationFingerprint(key: Uint8Array): Promise<string>;
export declare function commitments(address: string): Promise<Readonly<{
    addressHash: string;
    publicKeyFingerprint: string;
    validationFingerprint: string;
}>>;
export interface Target {
    destination: Destination;
    key: Uint8Array;
}
export declare function resolve(address: string, key: Uint8Array): Promise<Target>;
export declare function bindRecipient(address: string, publicKey: Uint8Array, signal?: AbortSignal): Task<Recipient>;
export declare function targetOf(handle: Recipient): Target;
export declare function generateIdentity(signal?: AbortSignal): Task<LocalKeys & {
    readonly decryptionKey: Uint8Array;
}>;
