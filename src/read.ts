import { hashAddress, isActiveAddress, resolve, selector } from './address.js'
import { binding, reader, validateDescriptor } from './attachments.js'
import { parseCommand } from './compose.js'
import { decrypt } from './crypto.js'
import { check, decode, fail, run, url } from './internal.js'
import { reportFingerprint } from './report-proof.js'
import { verify } from './signatures.js'
import { inboxFrame, openFrame, parseFrame } from './wire.js'
import type { Header } from './wire.js'
import type { MailboxOptions } from './platform-types.js'
import type { Incoming, Opened, OpenedFile, VerifiedCommand, VerifiedMessage } from './types.js'

export type Replies = WeakMap<VerifiedMessage, { from: string, to: string }>

function fields(header: Header) {
  const { timestamp, subject, message } = header
  check((subject == null || typeof subject === 'string') && (message == null || typeof message === 'string'))
  return { timestamp: Number.isSafeInteger(timestamp) && timestamp > 0 && timestamp <= 8640000000000000
    ? timestamp : 0, subject: subject ?? '', body: message ?? '' }
}
function content(header: Header) {
  if (header.msgType === 'SPACE_TRANSFER') {
    const password = header.spaceTransfer?.password
    check(password === undefined || typeof password === 'string')
    return Object.freeze({ kind: 'transfer' as const, ...(password === undefined ? {} : { password }) })
  }
  check(header.msgType === undefined || header.msgType === 'RECORD' || header.msgType === 'CHECKBOX')
  return Object.freeze({ kind: header.msgType === 'CHECKBOX' ? 'checklist' as const : 'message' as const })
}

export async function receive(options: MailboxOptions, input: Incoming, routes: Replies,
                              signal: AbortSignal): Promise<Opened> {
  const { sealedHeader } = input
  const descriptors = [...input.descriptors]
  const recipientHash = await selector(input.recipientHash)
  const data = inboxFrame(sealedHeader)
  const { header, key, owner } = await openFrame(options, data, recipientHash, signal)
  const kind = await verify(header, options.directory, signal)
  const { sender } = header
  if (header.cmd || header.msgType === 'C2' || header.msgType === 'SPACE_SHARE') {
    if (kind === 'verification-unavailable') return fail('verification-unavailable')
    check(kind === 'verified' && sender, 'unverified-command')
    check(typeof header.cmd === 'string' && !descriptors.length && !header.attachments.length)
    const command = parseCommand(header.cmd)
    return Object.freeze({ kind: 'command', sender, command, timestamp: fields(header).timestamp }) as VerifiedCommand
  }
  check(descriptors.length === header.attachments.length, 'attachment-error')
  const attachments = []
  const composite = url(data.composite)
  for (const [i, f] of header.attachments.entries()) {
    const descriptor = descriptors[i]!
    const info = await validateDescriptor(descriptor, binding(f, composite, recipientHash),
      options.attachmentReads === 'allow-single-iv', true)
    attachments.push(reader(f, descriptor, key, info, options.closed, options.attachmentReads))
  }
  const message = { ...fields(header), content: content(header), attachments: Object.freeze(attachments) }
  if (kind === 'verified' && sender) {
    const item = Object.freeze({ ...message, kind, sender }) as VerifiedMessage
    if (owner && isActiveAddress(owner.address) && await hashAddress(owner.address) === recipientHash) {
      const { address, publicKey } = owner
      await resolve(address, publicKey)
      routes.set(item, { from: address, to: sender })
    }
    return item
  }
  check(kind !== 'verified')
  const proof = await reportFingerprint(header, recipientHash)
  return Object.freeze({ ...message, kind, ...(typeof sender === 'string' ? { claimedSender: sender } : {}),
    ...(proof ? { reportFingerprint: proof } : {}) })
}

export async function readFile(options: MailboxOptions, bytes: Uint8Array,
                               signal: AbortSignal): Promise<OpenedFile> {
  // Validate lengths against the supplied view before allocating the retained copy.
  const view = parseFrame(bytes, true)
  const data = { iv: Uint8Array.from(view.iv), ciphertext: Uint8Array.from(view.ciphertext),
    composite: Uint8Array.from(view.composite), payload: Uint8Array.from(view.payload) }
  const { header, key } = await openFrame(options, data, undefined, signal)
  check(!header.cmd && (header.msgType === undefined || header.msgType === 'RECORD' || header.msgType === 'CHECKBOX'))
  const kind = await verify(header, options.directory, signal)
  let offset = 0
  const attachments = header.attachments.map(({ name, type, size, iv, encryptedLen }) => {
    check(encryptedLen === size + 16 && offset + encryptedLen <= data.payload.length, 'attachment-error')
    const part = data.payload.subarray(offset, offset + encryptedLen)
    offset += encryptedLen
    return Object.freeze({ name, type, size, read(cancel?: AbortSignal) {
      return run(options.closed, cancel, () => decrypt(key, decode(iv), part), 'attachment-error')
    } })
  })
  check(offset === data.payload.length, 'attachment-error')
  const author: OpenedFile['author'] = kind === 'verified' ? { kind, sender: header.sender! }
    : { kind, ...(typeof header.sender === 'string' ? { claimedSender: header.sender } : {}) }
  return Object.freeze({ ...fields(header), kind: header.msgType === 'RECORD' ? 'message' : 'checklist',
    author: Object.freeze(author), attachments: Object.freeze(attachments) })
}
