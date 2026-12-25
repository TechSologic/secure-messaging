import type { ArchiveBinding } from './platform-types.js';
import type { FileHeader } from './wire.js';
export declare function binding(f: FileHeader, composite: string, hash: string): ArchiveBinding;
/** Check the sealed file and inbox binding. Published uploads must omit local metadata. */
export declare function checkDescriptor(raw: string, expected: ArchiveBinding, usage: 'upload' | 'read'): undefined;
