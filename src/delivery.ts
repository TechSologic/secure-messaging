import { finish, writer } from './attachments.js'
import { binding, checkDescriptor } from './descriptors.js'
import { callAdapter, check, current, run, unwrap, url } from './internal.js'
import { checkUploadLimits, frame, type FileHeader, type Header } from './wire.js'
import type { Delivery, Destination, PreparedMessage, Publication, Task } from './types.js'

interface MessageKeys {
  readonly headerKey: CryptoKey
  readonly attachmentKey: CryptoKey
  readonly composite: Uint8Array
}

interface Pending {
  readonly files: readonly FileHeader[]
  readonly composite: string
  readonly destination: Destination
  readonly attachmentKey?: CryptoKey
  readonly signed: boolean
  readonly seal: (signal: AbortSignal) => Promise<Omit<Publication, 'descriptors'>>
}

export function prepareSignedStream(
  header: Header, destination: Destination, keys: MessageKeys, parent: AbortSignal,
  sign: (signal: AbortSignal) => Promise<string | undefined>
): PreparedMessage {
  checkUploadLimits(header)
  return prepared({
    destination, files: header.attachments, signed: true,
    composite: url(keys.composite), attachmentKey: keys.attachmentKey,
    async seal(active) {
      const replyAddressHash = await sign(active)
      current(active)
      const sealedHeader = url(await frame(header, keys.headerKey, keys.composite))
      return { destination, kind: 'message', sealedHeader, ...(replyAddressHash ? { replyAddressHash } : {}) }
    }
  }, parent)
}

export async function prepare(
  header: Header, destination: Destination, kind: Publication['kind'],
  keys: MessageKeys, parent?: AbortSignal, replyAddressHash?: string
): Promise<PreparedMessage> {
  const sealedHeader = url(await frame(header, keys.headerKey, keys.composite))
  const files = header.attachments.map(({ name, type, size, iv, encryptedLen }) =>
    ({ name, type, size, iv, encryptedLen }))
  return prepared({
    destination, files, signed: false, composite: url(keys.composite),
    ...(files.length ? { attachmentKey: keys.attachmentKey } : {}),
    seal: async () => ({ destination, kind, sealedHeader, ...(replyAddressHash ? { replyAddressHash } : {}) })
  }, parent)
}

async function upload<T>(pending: Pending, via: Delivery<T>, signal: AbortSignal): Promise<Publication> {
  const descriptors: string[] = []
  for (const [index, meta] of pending.files.entries()) {
    current(signal)
    check(via.upload && pending.attachmentKey, 'attachment-error')
    const info = binding(meta, pending.composite, pending.destination.addressHash)
    const scope = new AbortController()
    try {
      const file = writer(meta, index, pending.attachmentKey, info, AbortSignal.any([signal, scope.signal]), pending.signed)
      const descriptor = unwrap(await via.upload(file, signal))
      current(signal)
      const parts = finish(file)
      if (parts) {
        meta.partSize = parts.partSize
        meta.partDigests = parts.partDigests
      }
      checkDescriptor(descriptor, info, 'upload')
      descriptors.push(descriptor)
    } finally { scope.abort() }
  }
  current(signal)
  const envelope = await pending.seal(signal)
  return Object.freeze({ ...envelope, descriptors: Object.freeze(descriptors) })
}

type State =
  | { stage: 'prepared', pending: Pending }
  | { stage: 'ready', owner: object, message: Publication }
  | { stage: 'busy' | 'finished' }

function prepared(pending: Pending, parent?: AbortSignal): PreparedMessage {
  const life = new AbortController()
  const closed = parent ? AbortSignal.any([life.signal, parent]) : life.signal
  let state: State = { stage: 'prepared', pending }
  closed.addEventListener('abort', () => { state = { stage: 'finished' } }, { once: true })

  async function deliver<T>(via: Delivery<T>, signal?: AbortSignal): Task<T> {
    let handedOff = false
    const result = await run(closed, signal, async active => {
      const attempt = state
      check(attempt.stage === 'prepared' || attempt.stage === 'ready', 'unavailable')
      check(attempt.stage === 'prepared' || attempt.owner === via, 'route-changed')
      state = { stage: 'busy' }
      try {
        const message = attempt.stage === 'ready' ? attempt.message : await upload(attempt.pending, via, active)
        current(active)
        handedOff = true
        const receipt = await callAdapter(() => via.publish(message, active), 'outcome-unknown')
        if (!receipt.ok && !closed.aborted) state = { stage: 'ready', owner: via, message }
        return unwrap(receipt)
      } finally {
        // Success and partial uploads are both terminal. Only a complete publication can be retried.
        if (state.stage === 'busy') state = { stage: 'finished' }
      }
    }, 'attachment-error')
    if (handedOff && !result.ok && (result.reason === 'cancelled' || result.reason === 'closed')) {
      return { ok: false, reason: 'outcome-unknown' }
    }
    return result
  }
  return Object.freeze({ deliver, close: () => life.abort() })
}
