import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { contentDigest } from '@techsologic/data-crypto/proofs'
import { check, random, run, url } from './internal.js'
import type { Destination, Recipient, Task } from './types.js'
import type { LocalKeys } from './platform-types.js'

const v3 = /^ul3_([A-Za-z0-9_-]{32,64})\.([A-Za-z0-9_-]{22,64})\.([A-Za-z0-9_-]{22,64})$/
export const isActiveAddress = (s: string) => typeof s === 'string' && v3.test(s)

function parseAddress(s: string) {
  const parts = typeof s === 'string' && v3.exec(s)
  check(parts, 'invalid-address')
  return parts
}

function routingHash(secret: string) {
  return contentDigest('unolock-receive-address-v2-secret\0' + secret, 'hex')
}

export function hashAddress(s: string) {
  return routingHash(parseAddress(s)[1]!)
}
export async function selector(addressOrHash: string) {
  return typeof addressOrHash === 'string' && /^[0-9a-f]{64}$/i.test(addressOrHash) ? addressOrHash.toLowerCase() : hashAddress(addressOrHash)
}

export function addressHash(s: string): Task<string> {
  return run(undefined, undefined, () => hashAddress(s))
}

export async function encryptionFingerprint(key: Uint8Array) {
  check(key.length === 1568, 'key-mismatch')
  return (await contentDigest('unolock-receive-address-v2-public-key\0' + url(key), 'base64url')).slice(0, 32)
}
export async function validationFingerprint(key: Uint8Array) {
  check(key.length === 1952, 'key-mismatch')
  return (await contentDigest('unolock-receive-address-v3-validation-key\0' + url(key), 'base64url')).slice(0, 32)
}
export async function commitments(address: string) {
  const parts = parseAddress(address)
  return Object.freeze({ addressHash: await routingHash(parts[1]!),
    publicKeyFingerprint: parts[2]!, validationFingerprint: parts[3]! })
}

export interface Target {
  destination: Destination
  key: Uint8Array
}
const targets = new WeakMap<Recipient, Target>()
export async function resolve(address: string, key: Uint8Array): Promise<Target> {
  const publicKey = Uint8Array.from(key)
  const binding = await commitments(address)
  check(await encryptionFingerprint(publicKey) === binding.publicKeyFingerprint, 'key-mismatch')
  return { destination: Object.freeze({ addressHash: binding.addressHash,
    validationFingerprint: binding.validationFingerprint }), key: publicKey }
}

export function bindRecipient(address: string, publicKey: Uint8Array, signal?: AbortSignal): Task<Recipient> {
  return run(undefined, signal, async () => {
    const target = await resolve(address, publicKey)
    const handle = Object.freeze({ ...target.destination }) as Recipient
    targets.set(handle, target)
    return handle
  }, 'invalid-address')
}
export function targetOf(handle: Recipient) {
  const target = targets.get(handle)
  check(target, 'invalid-address')
  return target
}

export function generateIdentity(signal?: AbortSignal): Task<LocalKeys & { readonly decryptionKey: Uint8Array }> {
  return run(undefined, signal, async () => {
    const kem = ml_kem1024.keygen()
    const dsa = ml_dsa65.keygen()
    try {
      const address = ['ul3_' + url(random(32)), await encryptionFingerprint(kem.publicKey),
        await validationFingerprint(dsa.publicKey)].join('.')
      check(!signal?.aborted, 'cancelled')
      return { address, publicKey: kem.publicKey, validationKey: dsa.publicKey,
        signingKey: dsa.secretKey, decryptionKey: kem.secretKey, keyId: 0, replyOnly: false }
    } catch (error) {
      kem.secretKey.fill(0)
      dsa.secretKey.fill(0)
      throw error
    }
  }, 'unavailable')
}
