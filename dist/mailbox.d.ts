import type { SavedAttachment, MailboxOptions, WorkerBridge } from './platform-types.js';
import type { Mailbox, Task } from './types.js';
export declare function createMailbox(config: MailboxOptions): Mailbox;
export declare function reopenAttachment(mailbox: Mailbox, binding: SavedAttachment, worker: WorkerBridge, signal?: AbortSignal): Task<void>;
