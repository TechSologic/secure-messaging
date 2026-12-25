/** @techsologic/secure-messaging/reports • delivery of signed service reports */
import type { Destination, PreparedMessage, Task, Text } from './types.js';
export interface ReportDestination extends Destination {
    readonly publicKeyFingerprint: string;
}
export interface ReportKeys {
    readonly publicKey: Uint8Array;
    readonly validationKeys: readonly Uint8Array[];
}
export interface ReportKeyStore {
    /** Supply a one-use copy. Seed handling and report signing stay inside the package. */
    loadSeed(signal: AbortSignal): Task<Uint8Array>;
}
export interface Reporter {
    fingerprint(signal?: AbortSignal): Task<string>;
    /** Check both commitments. The report carries no contact or command authority. */
    seal(to: ReportDestination, keys: ReportKeys, report: Text & {
        readonly timestamp: number;
    }, signal?: AbortSignal): Task<PreparedMessage>;
}
export declare function reportDestination(address: string): Task<ReportDestination>;
export declare function createReporter(store: ReportKeyStore, closed: AbortSignal): Reporter;
