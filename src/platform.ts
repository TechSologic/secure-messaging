import { attempt } from './internal.js'
import { combine, separate } from './wire.js'
export type * from './platform-types.js'
export { addressHash, generateIdentity, isActiveAddress } from './address.js'
export { sealGreeting, openGreeting } from './greeting.js'
export { wrapGrant, readGrant, multipartInfo, archiveInfo, attachWorker, recordWorkerPart,
  decryptVerifiedPart } from './attachments.js'
export { reopenAttachment } from './mailbox.js'

/** Reframe separately stored whole-file ciphertexts. Streamed parts have their own reader. */
export function combineFile(header: Uint8Array, attachments: readonly Uint8Array[]) {
  return attempt(() => combine(header, attachments))
}
/** Supply the original ordered plaintext file lengths. */
export function detachFile(bytes: Uint8Array, sizes: readonly number[]) {
  return attempt(() => separate(bytes, sizes))
}
