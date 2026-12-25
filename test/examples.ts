// Application examples. Each delivery adapter is scoped to one send.
// Its upload capability, local ID and retry policy stay in the application.
import {
  bindRecipient, createMailbox, sealAnonymous,
  type Command, type Delivery, type Incoming, type Mailbox, type Note,
  type OutgoingFile, type PreparedMessage, type Recipient, type ReplyDraft, type Result, type VerifiedCommand
} from '@techsologic/secure-messaging'
import {
  archiveInfo, attachWorker, decryptVerifiedPart, multipartInfo, openGreeting, recordWorkerPart, sealGreeting,
  type ArchiveBinding, type AttachmentParts, type Directory, type KeyStore, type WorkerBridge
} from '@techsologic/secure-messaging/platform'
import {
  createReporter, type ReportDestination, type ReportKeys, type ReportKeyStore
} from '@techsologic/secure-messaging/reports'

export function signedIn(keys: KeyStore, directory: Directory, closed: AbortSignal) {
  return createMailbox({ keys, directory, closed })
}

// The host resolves a label or URL locally before passing the exact address.
export async function sendSigned(mail: Mailbox, from: string, address: string,
                           publicKey: Uint8Array, draft: Note, delivery: Delivery<number>) {
  const to = await bindRecipient(address, publicKey)
  if (!to.ok) return to
  const sent = await mail.seal({ ...draft, from, to: to.value })
  if (!sent.ok) return sent
  return deliverOnce(sent.value, delivery)
}

export async function sendAnonymous(address: string, publicKey: Uint8Array, files: readonly File[],
                           delivery: Delivery<number>) {
  const to = await bindRecipient(address, publicKey)
  if (!to.ok) return to
  const prepared = await sealAnonymous({
    to: to.value, subject: 'Documents', body: 'Signed copies attached.',
    attachments: files.map(({ name, type, size }) => ({ name, type, size }))
  })
  if (!prepared.ok) return prepared
  return deliverOnce(prepared.value, delivery)
}

// A single-attempt example. A retrying host keeps the prepared object and adapter
// until the outcome is known, reconciles uncertain publishes and closes on exit.
async function deliverOnce<T>(prepared: PreparedMessage, delivery: Delivery<T>): Promise<Result<T>> {
  try { return await prepared.deliver(delivery) }
  finally { prepared.close() }
}

// The upload adapters call these inside Delivery.upload, with the indexed source file.
// The host finishes its storage transaction and returns the serialized descriptor.
export async function startWorkerUpload(file: OutgoingFile,
                                      worker: WorkerBridge, signal: AbortSignal) {
  const info = archiveInfo(file)
  if (!info.ok) return info
  const connected = await attachWorker(file, worker, signal)
  if (!connected.ok) return connected
  return info
}

// After startWorkerUpload, call once for each signed upload part, before
// transferring the buffer. Retry storage with the existing ciphertext.
export async function sendWorkerPart(file: OutgoingFile, index: number, plaintext: Uint8Array,
                                     send: (bytes: Uint8Array) => Promise<Result<void>>, signal: AbortSignal) {
  const recorded = await recordWorkerPart(file, index, plaintext, signal)
  if (!recorded.ok) return recorded
  return send(plaintext)
}

// In the trusted worker, use the matching binding, key and hashes received
// through transferVerified. A video seek needs just the affected full parts.
export async function readVideoRange(key: CryptoKey, info: ArchiveBinding, parts: AttachmentParts,
                                     index: number, ciphertext: Uint8Array, start: number, end: number,
                                     signal: AbortSignal): Promise<Result<Uint8Array>> {
  const part = await decryptVerifiedPart(key, info, parts, index, ciphertext, signal)
  if (!part.ok) return part
  return { ok: true, value: part.value.slice(start, end) }
}

export async function startInlineUpload(file: OutgoingFile,
                                      firstChunk: Uint8Array, signal: AbortSignal) {
  const info = multipartInfo(file)
  if (!info.ok) return info
  // An empty file supplies one empty first chunk. Retry storage with the same encrypted bytes.
  const encrypted = await file.encryptNext(firstChunk, signal)
  if (!encrypted.ok) return encrypted
  return { ok: true, value: { init: info.value, partNumber: 1, bytes: encrypted.value } } as const
}

export async function receive(mail: Mailbox, incoming: Incoming,
                              authorize: (command: VerifiedCommand) => Promise<boolean>,
                              execute: (command: VerifiedCommand) => Promise<void>) {
  const result = await mail.open(incoming)
  if (!result.ok) {
    if (result.reason === 'verification-unavailable') return 'keep pending'
    return result
  }
  const item = result.value
  switch (item.kind) {
    case 'command':
      // Apply the expected identity, contact or invitation rules and validate the payload here.
      if (!await authorize(item)) return 'denied'
      return execute(item)
    case 'verified':
      return { subject: item.subject, sender: item.sender,
        reply: (draft: ReplyDraft) => mail.reply(item, draft) }
    case 'unsigned':
    case 'verification-unavailable':
      return { subject: item.subject, body: item.body, status: item.kind }
  }
}

export function command(mail: Mailbox, to: Recipient, from: string,
                        role: 'identity' | 'address', command: Command) {
  return mail.sealCommand({ from: { kind: role, address: from }, to, command })
}

export async function portable(mail: Mailbox, from: string, to: Recipient, file: File) {
  return mail.sealFile({ from, to, subject: 'Copy', body: 'For your records',
    attachments: [{ name: file.name, type: file.type, size: file.size,
      bytes: new Uint8Array(await file.arrayBuffer()) }] })
}

export async function greeting(address: string, text: string) {
  const encoded = await sealGreeting(address, text)
  if (!encoded.ok) return encoded
  return openGreeting(address, encoded.value)
}

export async function sendReport(store: ReportKeyStore, closed: AbortSignal,
                                 to: ReportDestination, keys: ReportKeys, via: Delivery<void>) {
  const reporter = createReporter(store, closed)
  const report = await reporter.seal(to, keys, {
    subject: 'Backup complete', body: 'Backup completed successfully.', timestamp: Date.now()
  })
  if (!report.ok) return report
  return deliverOnce(report.value, via)
}
