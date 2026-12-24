import { decryptAttachmentPart, encryptAttachmentPart, exportAttachmentKey, receiveAttachmentKey }
  from '@techsologic/data-crypto/attachments'
import { attempt, base64, check, current, decode, fail, run, unwrap, url } from './internal.js'
import type { IncomingFile, OutgoingFile, Task } from './types.js'
import type { ArchiveBinding, AttachmentGrant, MailboxOptions, WorkerBridge } from './platform-types.js'
import type { FileHeader } from './wire.js'
import { selector } from './address.js'
import type { SavedAttachment } from './platform-types.js'
import { compositeSize, decapsulate } from './crypto.js'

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

interface PartState {
  key: CryptoKey
  info: ArchiveBinding
  closed: AbortSignal
  usage: 'encrypt' | 'decrypt'
  mode?: 'inline' | 'worker'
  complete: boolean
  busy: boolean
}

const states = new WeakMap<OutgoingFile | IncomingFile, PartState>()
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

export function binding(f: FileHeader, composite: string, hash: string) {
  return Object.freeze({ key: composite, iv: base64(decode(f.iv)), addr: hash, v: 2 as const })
}
export function archiveInfo(file: OutgoingFile) {
  return attempt(() => {
    const state = stateOf(file)
    check(state.usage === 'encrypt' && state.info.v === 2, 'attachment-error')
    return { ...state.info, v: 2 as const }
  })
}
export function multipartInfo(file: OutgoingFile) {
  return attempt(() => {
    const info = unwrap(archiveInfo(file))
    return { key: info.key, iv: url(decode(info.iv)), fileSize: file.size }
  })
}

export async function validateDescriptor(raw: string, expected: ReturnType<typeof binding>, allowSingle: boolean,
                                         incoming = false) {
  check(typeof raw === 'string' && raw.length > 0, 'attachment-error')
  const archive = JSON.parse(raw)
  const arr = archive?.arr
  check(archive?.t === 'Msg' && arr && arr.key === expected.key && arr.iv === expected.iv
    && (arr.v === 2 || (allowSingle && (arr.v === undefined || arr.v === 1))), 'attachment-error')
  if (incoming && arr.addr !== undefined) {
    check(await selector(arr.addr) === expected.addr, 'attachment-error')
  } else if (incoming) check(allowSingle, 'attachment-error')
  else check(arr.addr === expected.addr && archive.m == null, 'attachment-error')
  return Object.freeze({ key: arr.key, iv: arr.iv, addr: expected.addr,
    ...(arr.v !== undefined ? { v: arr.v } : {}) }) as ArchiveBinding
}

export function writer(metadata: FileHeader, index: number, key: CryptoKey, info: ReturnType<typeof binding>,
                       closed: AbortSignal) {
  const { name, type, size } = metadata
  let offset = 0
  let counter = 0
  const state: PartState = { key, info, closed, usage: 'encrypt', complete: false, busy: false }
  const file: OutgoingFile = {
    name, type, size, index,
    encryptNext(plaintext, signal) {
      return run(closed, signal, async active => {
        check(states.has(file) && !state.busy && !state.complete && state.mode !== 'worker', 'attachment-error')
        check(plaintext instanceof Uint8Array && (plaintext.length > 0 || size === 0)
          && offset + plaintext.length <= size, 'attachment-error')
        state.mode = 'inline'
        state.busy = true
        const length = plaintext.length
        try {
          const result = await encryptAttachmentPart(key, info, counter, plaintext)
          current(active)
          check(result.ok, 'attachment-error')
          counter++
          offset += length
          state.complete = offset === size
          return result.value
        } catch (error) {
          // A started encryption consumes the counter even if its caller cancels.
          states.delete(file)
          throw error
        } finally { state.busy = false }
      }, 'attachment-error')
    }
  }
  states.set(file, state)
  return Object.freeze(file)
}

export function finish(file: OutgoingFile) {
  const state = stateOf(file)
  check(state.complete && !state.busy, 'attachment-error')
  states.delete(file)
}

export function reader(metadata: FileHeader, descriptor: string, key: CryptoKey, info: ArchiveBinding,
                       closed: AbortSignal, policy: MailboxOptions['attachmentReads']) {
  const { name, type, size, managedArchiveAccess } = metadata
  const state: PartState = { key, info, closed, usage: 'decrypt', complete: false, busy: false }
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
  states.set(file, state)
  return Object.freeze(file)
}

async function transfer(state: PartState, worker: WorkerBridge, signal: AbortSignal) {
  const { info, key, usage } = state
  current(signal)
  const material = worker.acceptsKeyHandle
    ? key.extractable ? await receiveAttachmentKey(await exportAttachmentKey(key), usage, false) : key
    : await exportAttachmentKey(key)
  current(signal)
  unwrap(await worker.transfer(info, usage, material, signal))
}

export function attachWorker(file: IncomingFile | OutgoingFile, worker: WorkerBridge,
                             signal?: AbortSignal): Task<void> {
  const state = states.get(file)
  return run(state?.closed, signal, async active => {
    check(state && !state.busy && !state.mode, 'attachment-error')
    state.mode = 'worker'
    state.busy = true
    try {
      await transfer(state, worker, active)
      current(active)
      state.complete = true
    } finally { state.busy = false }
  }, 'attachment-error')
}

export async function reopen(options: MailboxOptions, input: SavedAttachment, worker: WorkerBridge,
                             signal: AbortSignal) {
  const { key: encoded, iv, addr, v, sample } = input
  const allowSingle = options.attachmentReads === 'allow-single-iv'
  check(addr !== undefined || allowSingle, 'attachment-error')
  const hash = addr === undefined ? undefined : await selector(addr)
  const info = Object.freeze({ key: encoded, iv, ...(hash ? { addr: hash } : {}),
    ...(v === undefined ? {} : { v }) })
  const composite = decode(info.key)
  check(composite.length === compositeSize && decode(info.iv).length === 12
    && (info.v === 2 || (allowSingle
      && (info.v === 1 || info.v === undefined))), 'attachment-error')
  const candidates = unwrap(await options.keys.decryptionKeys(info.addr, signal))
  try {
    current(signal)
    // Decapsulation alone cannot select a key. Use an authenticated part if the selector is ambiguous.
    check(candidates.length && (candidates.length === 1 || sample), 'key-unavailable')
    for (const candidate of candidates) {
      current(signal)
      const key = await decapsulate(composite, candidate.privateKey, options.workerKeyTransport === 'jwk')
      if (sample) {
        check(Number.isInteger(sample.index) && sample.index >= 0 && sample.index <= 0xffffffff, 'attachment-error')
        const part = await decryptAttachmentPart(key, info, sample.index, sample.bytes, options.attachmentReads)
        if (!part.ok) continue
        part.value.fill(0)
      }
      return await transfer({ key, usage: 'decrypt', info, closed: options.closed, complete: false, busy: false }, worker, signal)
    }
    fail('attachment-error')
  } finally { for (const candidate of candidates) candidate.privateKey.fill(0) }
}
