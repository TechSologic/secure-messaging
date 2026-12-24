import { check, concat, current, decode, fail, random, text, unwrap, utf8, validSize } from './internal.js'
import { compositeSize, decapsulate, decrypt, encrypt, matchesOwner } from './crypto.js'
import type { FileInfo } from './types.js'
import type { MailboxOptions } from './platform-types.js'

export interface FileHeader extends FileInfo {
  iv: string
  encryptedLen: number
  managedArchiveAccess?: unknown
}

export interface Header {
  subject: string
  message: string
  msgType?: 'RECORD' | 'CHECKBOX' | 'SPACE_TRANSFER' | 'C2' | 'SPACE_SHARE'
  sender?: string
  timestamp: number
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

function u32(n: number) {
  check(validSize(n) && n <= 0xffffffff, 'limit-exceeded')
  const bytes = new Uint8Array(4)
  new DataView(bytes.buffer).setUint32(0, n, true)
  return bytes
}

export function checkText(subject: string, body: string) {
  check(typeof subject === 'string' && typeof body === 'string')
  check(utf8(subject).length <= 4096 && utf8(body).length <= 65536, 'limit-exceeded')
}

export function checkMetadata(files: readonly FileInfo[]) {
  check(Array.isArray(files))
  check(files.length <= 512, 'limit-exceeded')
  for (const f of files) {
    check(typeof f.name === 'string' && typeof f.type === 'string' && validSize(f.size))
    check(utf8(f.name).length <= 1024 && utf8(f.type).length <= 256, 'limit-exceeded')
  }
}

export async function frame(header: Header, key: CryptoKey, composite: Uint8Array, inline?: Uint8Array[]) {
  checkText(header.subject, header.message)
  checkMetadata(header.attachments)
  check(utf8(JSON.stringify(header.attachments)).length <= 48 * 1024, 'limit-exceeded')
  const iv = random(12)
  const bytes = utf8(JSON.stringify(header))
  try {
    check(bytes.length <= 112 * 1024, 'limit-exceeded')
    const ciphertext = await encrypt(key, iv, bytes)
    const prefix = inline ? [u32(inline.reduce((n, f) => n + f.length, 0)), ...inline] : [Uint8Array.of(12)]
    return concat(...prefix, iv, u32(ciphertext.length), ciphertext, composite)
  } finally { bytes.fill(0) }
}

// Deployed readers accept stored headers larger than today's writer limits.
const readLimit = 10 * 1024 * 1024
export function inboxFrame(encoded: string) {
  check(typeof encoded === 'string' && encoded.length <= Math.ceil((17 + readLimit + compositeSize) / 3) * 4)
  return parseFrame(decode(encoded), false)
}
export function parseFrame(bytes: Uint8Array, portable: boolean) {
  check(bytes.length >= (portable ? 20 : 17) + 16 + compositeSize)
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length)
  if (!portable) check(bytes[0] === 12)
  const offset = portable ? 4 + view.getUint32(0, true) : 1
  check(offset + 16 <= bytes.length)
  const length = view.getUint32(offset + 12, true)
  check(length >= 16 && length <= readLimit && offset + 16 + length + compositeSize === bytes.length)
  return {
    payload: bytes.subarray(4, portable ? offset : 4),
    iv: bytes.subarray(offset, offset + 12),
    ciphertext: bytes.subarray(offset + 16, offset + 16 + length),
    composite: bytes.subarray(offset + 16 + length)
  }
}

function readHeader(bytes: Uint8Array): Header {
  const h: Header = JSON.parse(text(bytes))
  check(h && Array.isArray(h.attachments))
  for (const f of h.attachments) {
    check(f && typeof f.name === 'string' && typeof f.type === 'string' && validSize(f.size)
      && validSize(f.encryptedLen) && decode(f.iv).length === 12)
  }
  // Preserve property order and every signed field until verification is complete.
  return h
}

export async function openFrame(options: MailboxOptions, input: ReturnType<typeof parseFrame>,
                                recipientHash: string | undefined, signal: AbortSignal) {
  const keys = unwrap(await options.keys.decryptionKeys(recipientHash, signal))
  try {
    current(signal)
    check(keys.length, 'key-unavailable')
    for (const candidate of keys) {
      let key: CryptoKey
      let bytes: Uint8Array
      try {
        key = await decapsulate(input.composite, candidate.privateKey,
          !!recipientHash && options.workerKeyTransport === 'jwk')
        bytes = await decrypt(key, input.iv, input.ciphertext)
      } catch {
        current(signal)
        continue
      }
      try {
        current(signal)
        const owner = candidate.owner && matchesOwner(candidate.privateKey, candidate.owner.publicKey)
          ? { address: candidate.owner.address, publicKey: Uint8Array.from(candidate.owner.publicKey) } : undefined
        return { header: readHeader(bytes), key, owner }
      } finally { bytes.fill(0) }
    }
    return fail('invalid-message')
  } finally {
    for (const candidate of keys) candidate.privateKey.fill(0)
  }
}

/** Convert whole-file framing without opening or serializing the signed header. */
export function combine(header: Uint8Array, files: readonly Uint8Array[]) {
  parseFrame(header, false)
  check(files.length <= 65535 && files.every(f => f.length >= 16))
  return concat(u32(files.reduce((n, file) => n + file.length, 0)), ...files, header.subarray(1))
}
export function separate(bytes: Uint8Array, sizes: readonly number[]) {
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
