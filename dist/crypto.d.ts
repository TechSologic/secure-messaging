export declare function matchesOwner(secret: Uint8Array, publicKey: Uint8Array): boolean;
export declare const compositeSize: number;
export type Payload = 'stream' | 'portable' | 'anonymous';
export declare function encapsulate(publicKey: Uint8Array, exportable: boolean, payload?: Payload): Promise<{
    headerKey: CryptoKey;
    attachmentKey: CryptoKey;
    composite: Uint8Array<ArrayBuffer>;
}>;
export declare function decapsulate(composite: Uint8Array, privateKey: Uint8Array, exportable: boolean): Promise<(purpose: "header" | Payload) => Promise<CryptoKey>>;
export declare function encrypt(key: CryptoKey, iv: Uint8Array, bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
export declare function decrypt(key: CryptoKey, iv: Uint8Array, bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
