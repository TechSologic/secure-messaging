import { decapsulate, matchesOwner } from './crypto.js'
import { callAdapter, check, current, fail, unwrap } from './internal.js'
import type { MailboxOptions } from './platform-types.js'

interface KeyRequest {
  readonly recipientHash: string | undefined
  readonly composite: Uint8Array
  readonly usage: 'inbox' | 'portable' | 'attachment'
}

/** Select only by authenticated content. With no sample, the store must identify one key. */
export async function selectRecipientKey<T>(
  options: MailboxOptions, request: KeyRequest, signal: AbortSignal,
  authenticate?: (key: CryptoKey) => Promise<T | undefined>
) {
  current(signal)
  const { recipientHash, composite, usage } = request
  const candidates = unwrap(await callAdapter(
    () => options.keys.decryptionKeys(recipientHash, signal), 'key-unavailable'))
  try {
    current(signal)
    check(candidates.length > 0, 'key-unavailable')
    if (!authenticate) check(usage === 'attachment' && candidates.length === 1, 'key-unavailable')
    const exportable = usage !== 'portable' && options.workerKeyTransport === 'jwk'
    for (const { privateKey, owner } of candidates) {
      current(signal)
      let key: CryptoKey
      try { key = await decapsulate(composite, privateKey, exportable) }
      catch { continue }
      current(signal)
      if (!authenticate) return { key }
      const verified = await authenticate(key)
      if (verified === undefined) continue
      const local = usage === 'inbox' && owner && matchesOwner(privateKey, owner.publicKey)
        ? { address: owner.address, publicKey: Uint8Array.from(owner.publicKey) } : undefined
      return { key, owner: local, verified }
    }
    fail(usage === 'attachment' ? 'attachment-error' : 'invalid-message')
  } finally {
    for (const candidate of candidates) candidate.privateKey.fill(0)
  }
}
