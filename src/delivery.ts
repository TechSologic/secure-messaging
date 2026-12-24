import { binding, finish, validateDescriptor, writer } from './attachments.js'
import { check, current, fail, run, unwrap, url } from './internal.js'
import { frame } from './wire.js'
import type { Header } from './wire.js'
import type { Delivery, Destination, PreparedMessage, Publication } from './types.js'

export async function prepare(
  header: Header, destination: Destination, kind: Publication['kind'],
  keys: { key: CryptoKey, composite: Uint8Array }, parent?: AbortSignal, replyAddressHash?: string
): Promise<PreparedMessage> {
  const sealedHeader = url(await frame(header, keys.key, keys.composite))
  const composite = url(keys.composite)
  const files = header.attachments.map(({ name, type, size, iv, encryptedLen }) =>
    ({ name, type, size, iv, encryptedLen }))
  let encryptionKey: CryptoKey | undefined = files.length ? keys.key : undefined
  const life = new AbortController()
  const closed = parent ? AbortSignal.any([life.signal, parent]) : life.signal
  let owner: object | undefined
  let ready: Publication | undefined
  let busy = false
  let sent = false

  function close() {
    encryptionKey = undefined
    owner = undefined
    ready = undefined
    life.abort()
  }

  async function upload<T>(via: Delivery<T>, signal: AbortSignal) {
    const descriptors: string[] = []
    for (const [index, meta] of files.entries()) {
      current(signal)
      check(via.upload && encryptionKey, 'attachment-error')
      const info = binding(meta, composite, destination.addressHash)
      const scope = new AbortController()
      try {
        const file = writer(meta, index, encryptionKey, info, AbortSignal.any([signal, scope.signal]))
        const descriptor = unwrap(await via.upload(file, signal))
        current(signal)
        finish(file)
        await validateDescriptor(descriptor, info, false)
        descriptors.push(descriptor)
      } finally { scope.abort() }
    }
    return Object.freeze({ destination, kind, sealedHeader, descriptors: Object.freeze(descriptors),
      ...(replyAddressHash ? { replyAddressHash } : {}) })
  }

  return Object.freeze({
    close,
    deliver<T>(via: Delivery<T>, signal?: AbortSignal) {
      return run(closed, signal, async active => {
        check(!busy && !sent, 'unavailable')
        check(!owner || owner === via, 'route-changed')
        busy = true
        try {
          if (!ready) {
            owner = via
            try {
              ready = await upload(via, active)
              encryptionKey = undefined
            } catch (error) {
              // Discard a partial write. Its indices cannot be allocated again.
              encryptionKey = undefined
              sent = true
              throw error
            }
          }
          current(active)
          let result
          try { result = await via.publish(ready, active) }
          catch { return fail('outcome-unknown') }
          if (result.ok) sent = true
          return unwrap(result)
        } finally { busy = false }
      }, 'attachment-error')
    }
  })
}
