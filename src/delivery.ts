import { finish, writer } from './attachments.js'
import { binding, checkDescriptor } from './descriptors.js'
import { callAdapter, check, current, run, unwrap, url } from './internal.js'
import { frame, type FileHeader, type Header } from './wire.js'
import type { Delivery, Destination, PreparedMessage, Publication, Task } from './types.js'

interface Pending {
  readonly files: readonly FileHeader[]
  readonly composite: string
  readonly key?: CryptoKey
  readonly envelope: Omit<Publication, 'descriptors'>
}

export async function prepare(
  header: Header, destination: Destination, kind: Publication['kind'],
  keys: { key: CryptoKey, composite: Uint8Array }, parent?: AbortSignal, replyAddressHash?: string
): Promise<PreparedMessage> {
  const sealedHeader = url(await frame(header, keys.key, keys.composite))
  // Keep only the fields needed by upload. The clear header and private grants stay out of the retry state.
  const files = header.attachments.map(({ name, type, size, iv, encryptedLen }) =>
    ({ name, type, size, iv, encryptedLen }))
  return prepared({
    files, composite: url(keys.composite), ...(files.length ? { key: keys.key } : {}),
    envelope: { destination, kind, sealedHeader, ...(replyAddressHash ? { replyAddressHash } : {}) }
  }, parent)
}

async function upload<T>(pending: Pending, via: Delivery<T>, signal: AbortSignal): Promise<Publication> {
  const descriptors: string[] = []
  for (const [index, meta] of pending.files.entries()) {
    current(signal)
    check(via.upload && pending.key, 'attachment-error')
    const info = binding(meta, pending.composite, pending.envelope.destination.addressHash)
    const scope = new AbortController()
    try {
      const file = writer(meta, index, pending.key, info, AbortSignal.any([signal, scope.signal]))
      const descriptor = unwrap(await via.upload(file, signal))
      current(signal)
      finish(file)
      checkDescriptor(descriptor, info, 'upload')
      descriptors.push(descriptor)
    } finally { scope.abort() }
  }
  return Object.freeze({ ...pending.envelope, descriptors: Object.freeze(descriptors) })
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
