import assert from 'node:assert/strict'
import { bindRecipient, createMailbox } from '@techsologic/secure-messaging'
import { addressHash, archiveInfo, generateIdentity } from '@techsologic/secure-messaging/platform'

export const ok = value => ({ ok: true, value })
export const bad = reason => ({ ok: false, reason })
export function value(result) {
  assert.equal(result.ok, true, result.reason)
  return result.value
}
export const bytes = (...values) => Uint8Array.from(values)
export const b64 = b => Buffer.from(b).toString('base64url')
export const raw = b => Uint8Array.from(Buffer.from(b, 'base64url'))
export const note = { subject: 'Résumé 🗝', body: '\uFEFFGrüße\nこんにちは\u0000' }
export const file = { name: 'März.txt', type: 'text/plain', size: 5 }
export async function identity() {
  const keys = value(await generateIdentity())
  return { ...keys, hash: value(await addressHash(keys.address)), recipient: value(await bindRecipient(keys.address, keys.publicKey)) }
}

export function options(owner, peer, extras = {}) {
  return {
    closed: new AbortController().signal,
    keys: {
      async signingKeys(source) {
        if (source.address !== owner.address) return bad('key-unavailable')
        const { address, publicKey, validationKey, signingKey, replyOnly, keyId } = owner
        return ok({ address, publicKey, validationKey, signingKey: signingKey.slice(), replyOnly, keyId })
      },
      async decryptionKeys(hash) {
        if (hash !== undefined && hash !== owner.hash) return bad('key-unavailable')
        return ok([{ privateKey: owner.decryptionKey.slice(), owner: { address: owner.address, publicKey: owner.publicKey } }])
      }
    },
    directory: {
      async encryptionKey(to) { return to.addressHash === peer.hash ? ok(peer.publicKey) : bad('route-changed') },
      async verificationKeys(to) { return ok(to.addressHash === peer.hash ? [peer.validationKey] : []) }
    },
    ...extras
  }
}
export async function pair() {
  const alice = await identity(), bob = await identity()
  const sender = createMailbox(options(alice, bob))
  const inbox = createMailbox(options(bob, alice))
  return { alice, bob, sender, inbox, route: { from: alice.address, to: bob.recipient } }
}

export const descriptor = info => JSON.stringify({ id: 'synthetic', t: 'Msg', arr: info })
export function delivered(pub) {
  return { recipientHash: pub.destination.addressHash, sealedHeader: pub.sealedHeader, descriptors: pub.descriptors }
}
export async function publish(prepared, upload) {
  const msg = value(await prepared)
  try { return value(await msg.deliver({ upload, publish: async p => ok(p) })) }
  finally { msg.close() }
}
export async function stream(prepared, parts) {
  const ciphertext = []
  const pub = await publish(prepared, async file => {
    const info = value(archiveInfo(file))
    const chunks = []
    for (const part of parts[file.index]) chunks.push(value(await file.encryptNext(part)))
    ciphertext.push(chunks)
    return ok(descriptor(info))
  })
  return { pub, ciphertext, input: delivered(pub) }
}
export const plainFixture = bytes(0, 1, 255, 3, 4)
