import { check, concat, current, decode, isHash, random, text, utf8, validSize } from './internal.js'
import { compositeSize, decrypt, encrypt } from './crypto.js'
import { selectRecipientKey } from './recipient-keys.js'
import { archivePartSize, checkParts, countParts, isDigest, metadataLimit } from './parts.js'
import type { Command, FileInfo } from './types.js'
import type { MailboxOptions } from './platform-types.js'

export interface FileHeader extends FileInfo {
  iv: string
  encryptedLen: number
  /** Sender-signed SHA-256 of the plaintext in a portable file. */
  digest?: string
  /** Signed streams use an ordered digest per plaintext part, including the final short part. */
  partSize?: number
  partDigests?: readonly string[]
  managedArchiveAccess?: unknown
}

export interface Header {
  subject: string
  message: string
  msgType: 'RECORD' | 'CHECKBOX' | 'SPACE_TRANSFER' | 'C2' | 'SPACE_SHARE'
  sender?: string
  timestamp: number
  /** Intended inbox; authenticated by the sender signature. */
  recipientHash?: string
  /** Intended recipient encryption key; authenticated by the sender signature. */
  recipientKeyFingerprint?: string
  replyProof?: string
  attachments: FileHeader[]
  signature?: string
  kid?: number
  senderValidationKey?: string
  cmd?: string
  spaceTransfer?: { password?: string }
  sharedSpaceInvite?: unknown
  nodeReport?: { version: number, key: string, signature: string }
}

export function parseCommand(json: string): Command {
  const command: Command = JSON.parse(json)
  check(command && Number.isSafeInteger(command.id) && typeof command.type === 'string'
    && command.type.length && typeof command.response === 'boolean')
  return command
}

function u32(n: number) {
  check(validSize(n) && n <= 0xffffffff, 'limit-exceeded')
  const bytes = new Uint8Array(4)
  new DataView(bytes.buffer).setUint32(0, n, true)
  return bytes
}

const attachmentLimit = 512
const headerLimit = 112 * 1024
const ciphertextLimit = headerLimit + 16

export function checkText(subject: string, body: string) {
  check(typeof subject === 'string' && typeof body === 'string')
  check(utf8(subject).length <= 4096 && utf8(body).length <= 65536, 'limit-exceeded')
}

export function checkMetadata(files: readonly FileInfo[]) {
  check(Array.isArray(files))
  check(files.length <= attachmentLimit, 'limit-exceeded')
  for (const f of files) {
    check(f && typeof f.name === 'string' && typeof f.type === 'string' && validSize(f.size))
    check(utf8(f.name).length <= 1024 && utf8(f.type).length <= 256, 'limit-exceeded')
  }
}

// Estimate the minimum header size before a signed upload starts. Smaller parts
// can require more digests, so check the exact serialized sizes again at framing.
export function checkUploadLimits(header: Header) {
  const files = header.attachments.map(f => ({ ...f, partSize: Math.min(f.size, archivePartSize), partDigests: [] }))
  let extra = 0
  for (const f of files) extra += 46 * countParts(f.size, f.partSize) - 1
  check(utf8(JSON.stringify(files)).length + extra <= metadataLimit, 'limit-exceeded')
  const projected = { ...header, attachments: files, replyProof: '', senderValidationKey: '', signature: '', kid: 0 }
  // Unpadded Base64URL lengths of the reply proof, ML-DSA-65 public key and signature.
  check(utf8(JSON.stringify(projected)).length + extra + 43 + 2603 + 4412 <= headerLimit, 'limit-exceeded')
}

function checkHeader(header: Header) {
  check(header && validSize(header.timestamp) && header.timestamp <= 8640000000000000)
  if (header.signature === undefined) {
    check(header.recipientHash === undefined && header.recipientKeyFingerprint === undefined)
  } else {
    check(typeof header.recipientKeyFingerprint === 'string'
      && /^[A-Za-z0-9_-]{32}$/.test(header.recipientKeyFingerprint)
      && (header.recipientHash === undefined || isHash(header.recipientHash)))
  }
  const { msgType, cmd } = header
  if (msgType === 'C2' || msgType === 'SPACE_SHARE') check(typeof cmd === 'string')
  else check(cmd === undefined && (msgType === 'RECORD' || msgType === 'CHECKBOX' || msgType === 'SPACE_TRANSFER'))
  checkText(header.subject, header.message)
  checkMetadata(header.attachments)
  for (const f of header.attachments) {
    if (header.signature !== undefined && header.recipientHash !== undefined) {
      check(f.digest === undefined && f.encryptedLen === f.size)
      checkParts(f)
    } else {
      check(f.partSize === undefined && f.partDigests === undefined)
      check(header.signature === undefined ? f.digest === undefined : isDigest(f.digest))
    }
  }
  check(utf8(JSON.stringify(header.attachments)).length <= metadataLimit, 'limit-exceeded')
}

export async function frame(header: Header, key: CryptoKey, composite: Uint8Array, inline?: Uint8Array[]) {
  checkHeader(header)
  const iv = random(12)
  const bytes = utf8(JSON.stringify(header))
  try {
    check(bytes.length <= headerLimit, 'limit-exceeded')
    const ciphertext = await encrypt(key, iv, bytes)
    const prefix = inline ? [u32(inline.reduce((n, f) => n + f.length, 0)), ...inline] : [Uint8Array.of(12)]
    return concat(...prefix, iv, u32(ciphertext.length), ciphertext, composite)
  } finally { bytes.fill(0) }
}

export function inboxFrame(encoded: string) {
  check(typeof encoded === 'string' && encoded.length <= Math.ceil((17 + ciphertextLimit + compositeSize) / 3) * 4)
  return parseFrame(decode(encoded), false)
}
export function parseFrame(bytes: Uint8Array, portable: boolean) {
  check(bytes.length >= (portable ? 20 : 17) + 16 + compositeSize)
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length)
  if (!portable) check(bytes[0] === 12)
  const offset = portable ? 4 + view.getUint32(0, true) : 1
  check(offset + 16 <= bytes.length)
  const length = view.getUint32(offset + 12, true)
  check(length >= 16 && length <= ciphertextLimit && offset + 16 + length + compositeSize === bytes.length)
  return {
    payload: bytes.subarray(4, portable ? offset : 4),
    iv: bytes.subarray(offset, offset + 12),
    ciphertext: bytes.subarray(offset + 16, offset + 16 + length),
    composite: bytes.subarray(offset + 16 + length)
  }
}

function readHeader(bytes: Uint8Array): Header {
  const h: Header = JSON.parse(text(bytes))
  checkHeader(h)
  for (const f of h.attachments) check(validSize(f.encryptedLen) && decode(f.iv).length === 12)
  // Preserve property order and every signed field until verification is complete.
  return h
}

export async function openFrame(options: MailboxOptions, input: ReturnType<typeof parseFrame>,
                                recipientHash: string | undefined, signal: AbortSignal) {
  const request = { recipientHash, composite: input.composite,
    usage: recipientHash ? 'inbox' as const : 'portable' as const }
  const { key, owner, recipientKeyFingerprint, verified } = await selectRecipientKey(options, request, signal, async key => {
    const bytes = await decrypt(key, input.iv, input.ciphertext).catch(() => undefined)
    if (!bytes) return
    try {
      current(signal)
      const value = readHeader(bytes)
      const payload = !recipientHash ? 'portable' : value.signature === undefined ? 'anonymous' : 'stream'
      return { value, payload }
    } finally { bytes.fill(0) }
  })
  if (verified.signature !== undefined) {
    check(verified.recipientHash === recipientHash &&
      verified.recipientKeyFingerprint === recipientKeyFingerprint)
  }
  return { key, owner, header: verified }
}

/** Convert whole-file framing without opening or serializing the signed header. */
export function combine(header: Uint8Array, files: readonly Uint8Array[]) {
  parseFrame(header, false)
  check(files.length <= attachmentLimit, 'limit-exceeded')
  check(files.every(f => f.length >= 16))
  return concat(u32(files.reduce((n, file) => n + file.length, 0)), ...files, header.subarray(1))
}
export function separate(bytes: Uint8Array, sizes: readonly number[]) {
  check(sizes.length <= attachmentLimit, 'limit-exceeded')
  const { payload } = parseFrame(bytes, true)
  let offset = 0
  const attachments = sizes.map(size => {
    check(validSize(size) && offset + size + 16 <= payload.length)
    const file = Uint8Array.from(payload.subarray(offset, offset + size + 16))
    offset += size + 16
    return file
  })
  check(offset === payload.length)
  return { header: concat(Uint8Array.of(12), bytes.subarray(4 + offset)), attachments }
}
