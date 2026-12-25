import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { check, concat, random, utf8 } from './internal.js';
export function matchesOwner(secret, publicKey) {
    const expected = ml_kem1024.getPublicKey(secret);
    return publicKey.length === expected.length && expected.every((b, i) => publicKey[i] === b);
}
export const compositeSize = 16 + 1568;
async function derive(secret, salt, usage, exportable) {
    let base;
    try {
        base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
    }
    finally {
        secret.fill(0);
    }
    // A worker may receive a serialized stream key. Keep the header and portable keys local.
    return (purpose) => crypto.subtle.deriveKey({
        name: 'HKDF', hash: 'SHA-256', salt: salt,
        info: utf8('unolock/secure-messaging/v1/' + purpose)
    }, base, { name: 'AES-GCM', length: 256 }, exportable && (purpose === 'stream' || purpose === 'anonymous'), [usage]);
}
export async function encapsulate(publicKey, exportable, payload = 'stream') {
    const salt = random(16);
    const { sharedSecret, cipherText } = ml_kem1024.encapsulate(publicKey);
    const keyFor = await derive(sharedSecret, salt, 'encrypt', exportable);
    const [headerKey, attachmentKey] = await Promise.all([keyFor('header'), keyFor(payload)]);
    return { headerKey, attachmentKey, composite: concat(salt, cipherText) };
}
export function decapsulate(composite, privateKey, exportable) {
    check(composite.length === compositeSize);
    return derive(ml_kem1024.decapsulate(composite.subarray(16), privateKey), composite.subarray(0, 16), 'decrypt', exportable);
}
export async function encrypt(key, iv, bytes) {
    return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, bytes));
}
export async function decrypt(key, iv, bytes) {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, bytes));
}
