import { decryptAttachmentPart, encryptAttachmentPart, exportAttachmentKey, receiveAttachmentKey }
  from '@techsologic/data-crypto/attachments'
import { attempt, check, current, decode, run, unwrap, url } from './internal.js'
import type { IncomingFile, OutgoingFile, Task } from './types.js'
import type { ArchiveBinding, AttachmentGrant, MailboxOptions, SavedAttachment, WorkerBridge } from './platform-types.js'
import type { FileHeader } from './wire.js'
import { selector } from './address.js'
import { checkReadPolicy, type UploadBinding } from './descriptors.js'
import { compositeSize } from './crypto.js'
import { selectRecipientKey } from './recipient-keys.js'

const grants = new WeakMap<AttachmentGrant, unknown>()
function makeGrant(material: unknown): AttachmentGrant {
  check(material && typeof material === 'object' && !Array.isArray(material), 'attachment-error')
  const handle = Object.freeze({}) as AttachmentGrant
  grants.set(handle, JSON.parse(JSON.stringify(material)))
  return handle
}
export const wrapGrant = (material: unknown) => attempt(() => makeGrant(material))
export function grantData(grant: AttachmentGrant) {
  check(grants.has(grant), 'attachment-error')
  return structuredClone(grants.get(grant))
}

interface WorkerKey {
  readonly key: CryptoKey
  readonly info: ArchiveBinding
  readonly usage: 'encrypt' | 'decrypt'
}

interface PartState extends WorkerKey {
  readonly closed: AbortSignal
  busy: boolean
}

interface ReaderState extends PartState {
  readonly usage: 'decrypt'
}

interface WriterState extends PartState {
  readonly usage: 'encrypt'
  readonly info: UploadBinding
  mode: 'new' | 'inline' | 'worker' | 'complete'
  counter: number
  offset: number
}

const states = new WeakMap<OutgoingFile | IncomingFile, WriterState | ReaderState>()
function stateOf(file: IncomingFile | OutgoingFile) {
  const state = states.get(file)
  check(state, 'attachment-error')
  check(!state.closed.aborted, 'closed')
  return state
}

export function readGrant(file: IncomingFile) {
  return attempt(() => {
    check(stateOf(file).usage === 'decrypt' && file.access, 'attachment-error')
    return grantData(file.access)
  })
}

export function archiveInfo(file: OutgoingFile) {
  return attempt(() => {
    const state = stateOf(file)
    check(state.usage === 'encrypt', 'attachment-error')
    return { ...state.info }
  })
}
export function multipartInfo(file: OutgoingFile) {
  return attempt(() => {
    const info = unwrap(archiveInfo(file))
    return { key: info.key, iv: url(decode(info.iv)), fileSize: file.size }
  })
}

export function writer(metadata: FileHeader, index: number, key: CryptoKey, info: UploadBinding,
                       closed: AbortSignal) {
  const { name, type, size } = metadata
  const file: OutgoingFile = Object.freeze({
    name, type, size, index,
    encryptNext(bytes: Uint8Array, signal?: AbortSignal) {
      return encryptNext(file, bytes, signal)
    }
  })
  states.set(file, { key, info, closed, usage: 'encrypt', mode: 'new', counter: 0, offset: 0, busy: false })
  closed.addEventListener('abort', () => states.delete(file), { once: true })
  return file
}

function encryptNext(file: OutgoingFile, plaintext: Uint8Array, signal?: AbortSignal) {
  const state = states.get(file)
  return run(state?.closed, signal, async active => {
    check(state?.usage === 'encrypt' && !state.busy &&
      (state.mode === 'new' || state.mode === 'inline'), 'attachment-error')
    check(plaintext instanceof Uint8Array && (plaintext.length > 0 || file.size === 0)
      && state.offset + plaintext.length <= file.size, 'attachment-error')
    state.mode = 'inline'
    state.busy = true
    const length = plaintext.length
    try {
      const result = await encryptAttachmentPart(state.key, state.info, state.counter, plaintext)
      current(active)
      check(result.ok, 'attachment-error')
      state.counter++
      state.offset += length
      if (state.offset === file.size) state.mode = 'complete'
      return result.value
    } catch (error) {
      // A started encryption consumes the counter even if its caller cancels.
      states.delete(file)
      throw error
    } finally { state.busy = false }
  }, 'attachment-error')
}

export function finish(file: OutgoingFile) {
  const state = stateOf(file)
  check(state.usage === 'encrypt' && state.mode === 'complete' && !state.busy, 'attachment-error')
  states.delete(file)
}

export function reader(metadata: FileHeader, descriptor: string, key: CryptoKey, info: ArchiveBinding,
                       closed: AbortSignal, policy: MailboxOptions['attachmentReads']) {
  const { name, type, size, managedArchiveAccess } = metadata
  const file: IncomingFile = {
    name, type, size, descriptor,
    ...(managedArchiveAccess != null ? { access: makeGrant(managedArchiveAccess) } : {}),
    decryptPart(index, bytes, signal) {
      return run(closed, signal, async () => {
        check(Number.isInteger(index) && index >= 0 && index <= 0xffffffff, 'attachment-error')
        const result = await decryptAttachmentPart(key, info, index, bytes, policy)
        check(result.ok, 'attachment-error')
        return result.value
      }, 'attachment-error')
    }
  }
  states.set(file, { key, info, closed, usage: 'decrypt', busy: false })
  return Object.freeze(file)
}

async function transfer(state: WorkerKey, worker: WorkerBridge, signal: AbortSignal) {
  const { info, key, usage } = state
  current(signal)
  let material: CryptoKey | JsonWebKey = key
  if (!worker.acceptsKeyHandle) {
    check(key.extractable, 'attachment-error')
    material = await exportAttachmentKey(key)
  } else if (key.extractable) {
    material = await receiveAttachmentKey(await exportAttachmentKey(key), usage, false)
  }
  current(signal)
  unwrap(await worker.transfer(info, usage, material, signal))
}

export function attachWorker(file: IncomingFile | OutgoingFile, worker: WorkerBridge,
                             signal?: AbortSignal): Task<void> {
  const state = states.get(file)
  return run(state?.closed, signal, async active => {
    check(state && !state.busy, 'attachment-error')
    if (state.usage === 'encrypt') {
      check(state.mode === 'new', 'attachment-error')
      state.mode = 'worker'
    }
    state.busy = true
    try {
      await transfer(state, worker, active)
      current(active)
      if (state.usage === 'encrypt') state.mode = 'complete'
    } finally { state.busy = false }
  }, 'attachment-error')
}

export async function reopen(options: MailboxOptions, input: SavedAttachment, worker: WorkerBridge,
                             signal: AbortSignal) {
  const { key: encoded, iv, addr, v, sample } = input
  checkReadPolicy(input, options.attachmentReads)
  const hash = addr === undefined ? undefined : await selector(addr)
  const info = Object.freeze({ key: encoded, iv, ...(hash ? { addr: hash } : {}),
    ...(v === undefined ? {} : { v }) })
  const composite = decode(info.key)
  check(composite.length === compositeSize && decode(info.iv).length === 12, 'attachment-error')
  if (sample) check(Number.isInteger(sample.index) && sample.index >= 0 && sample.index <= 0xffffffff, 'attachment-error')
  const authenticate = sample && (async (key: CryptoKey) => {
    const part = await decryptAttachmentPart(key, info, sample.index, sample.bytes, options.attachmentReads)
    if (!part.ok) return
    part.value.fill(0)
    return true
  })
  const { key } = await selectRecipientKey(options,
    { recipientHash: hash, composite, usage: 'attachment' }, signal, authenticate)
  await transfer({ key, usage: 'decrypt', info }, worker, signal)
}
