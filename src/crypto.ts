import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { check, concat, random, utf8 } from './internal.js'

export function matchesOwner(secret: Uint8Array, publicKey: Uint8Array) {
  const expected = ml_kem1024.getPublicKey(secret)
  return publicKey.length === expected.length && expected.every((b, i) => publicKey[i] === b)
}

export const compositeSize = 16 + 1568

async function derive(secret: Uint8Array, salt: Uint8Array, usage: 'encrypt' | 'decrypt', exportable: boolean) {
  let base
  try { base = await crypto.subtle.importKey('raw', secret as BufferSource, 'HKDF', false, ['deriveKey']) }
  finally { secret.fill(0) }
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource,
    info: utf8('AES-GCM key derivation') }, base, { name: 'AES-GCM', length: 256 }, exportable, [usage])
}

export async function encapsulate(publicKey: Uint8Array, exportable: boolean) {
  const salt = random(16)
  const { sharedSecret, cipherText } = ml_kem1024.encapsulate(publicKey)
  return { key: await derive(sharedSecret, salt, 'encrypt', exportable), composite: concat(salt, cipherText) }
}
export function decapsulate(composite: Uint8Array, privateKey: Uint8Array, exportable: boolean) {
  check(composite.length === compositeSize)
  return derive(ml_kem1024.decapsulate(composite.subarray(16), privateKey),
    composite.subarray(0, 16), 'decrypt', exportable)
}
export async function encrypt(key: CryptoKey, iv: Uint8Array, bytes: Uint8Array) {
  return new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource }, key, bytes as BufferSource))
}
export async function decrypt(key: CryptoKey, iv: Uint8Array, bytes: Uint8Array) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as BufferSource }, key, bytes as BufferSource))
}
