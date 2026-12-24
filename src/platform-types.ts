import type { Destination, Task } from './types.js'

export interface MailboxOptions {
  /** End all outstanding work on account change, expiry or session closure. */
  readonly closed: AbortSignal
  /** Explicit per-deployment read policy. All writers use counter mode. */
  readonly attachmentReads?: 'counter' | 'allow-single-iv'
  /** Opt in only for a trusted worker that needs JSON key transport. */
  readonly workerKeyTransport?: 'handle' | 'jwk'
  readonly keys: KeyStore
  readonly directory: Directory
}
export interface Directory {
  /** Look up only public routing data. The library independently checks key bindings. */
  encryptionKey(destination: Destination, signal: AbortSignal): Task<Uint8Array>
  /** Only consulted when a signed header omits its verification key. */
  verificationKeys(destination: Destination, keyId: number, signal: AbortSignal): Task<readonly Uint8Array[]>
}

export interface LocalKeys {
  readonly address: string
  readonly publicKey: Uint8Array
  readonly validationKey: Uint8Array
  readonly signingKey: Uint8Array
  readonly keyId: number
  readonly replyOnly: boolean
}
export interface DecryptionKey {
  readonly privateKey: Uint8Array
  /** Only an exact owned address match can supply a local reply context. */
  readonly owner?: { readonly address: string, readonly publicKey: Uint8Array }
}
export interface KeyStore {
  /** Return one-use copies. The library checks the selected address, binding and key pair. */
  signingKeys(source: { kind: 'address' | 'identity', address: string }, signal: AbortSignal): Task<LocalKeys>
  /** The host selects authorized recipient keys. A portable file has no inbox selector. */
  decryptionKeys(recipientHash: string | undefined, signal: AbortSignal): Task<readonly DecryptionKey[]>
}
/** Only the storage adapter handles application-specific archive authorization material. */
declare const grant: unique symbol
export interface AttachmentGrant { readonly [grant]: true }
/** Worker archives use the Base64 IV, public encapsulation and inbox selector. */
export interface ArchiveBinding {
  readonly key: string
  readonly iv: string
  readonly addr?: string
  readonly v?: number
}
export interface SavedAttachment extends ArchiveBinding {
  /** Authenticated part for selecting one key when several historical candidates exist. */
  readonly sample?: { readonly index: number, readonly bytes: Uint8Array }
}
export interface WorkerBridge {
  readonly acceptsKeyHandle: boolean
  /** Transfer through the authorized worker endpoint for the lifetime of the operation. */
  transfer(info: ArchiveBinding, usage: 'encrypt' | 'decrypt', key: CryptoKey | JsonWebKey, signal: AbortSignal): Task<void>
}
