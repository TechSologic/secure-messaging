import { type Target } from './address.js';
import type { MailboxOptions } from './platform-types.js';
import type { AnonymousDraft, CommandDraft, Draft, FileDraft, PreparedMessage, Task } from './types.js';
export declare function sealAnonymous(draft: AnonymousDraft, signal?: AbortSignal): Task<PreparedMessage>;
export declare function compose(options: MailboxOptions, from: string, target: Target, draft: Draft, signal: AbortSignal): Promise<PreparedMessage>;
export declare function composeCommand(options: MailboxOptions, draft: CommandDraft, signal: AbortSignal): Promise<PreparedMessage>;
export declare function portable(options: MailboxOptions, from: string, target: Target, draft: FileDraft, signal: AbortSignal): Promise<Uint8Array<ArrayBuffer>>;
