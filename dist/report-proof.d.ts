import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type { Header } from './wire.js';
export declare function fingerprint(key: Uint8Array): Promise<string>;
export declare function signReport(header: Header, hash: string, keys: ReturnType<typeof ml_dsa65.keygen>): void;
export declare function reportFingerprint(h: Header, hash: string): Promise<string | undefined>;
