import type { Task } from './types.js';
export declare function sealGreeting(address: string, message: string): Task<string>;
export declare function openGreeting(address: string, encoded: string): Task<string>;
