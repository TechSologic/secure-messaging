import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { contentDigest } from '@techsologic/data-crypto/proofs';
import { check, random, run, url } from './internal.js';
const v3 = /^ul3_([A-Za-z0-9_-]{32,64})\.([A-Za-z0-9_-]{22,64})\.([A-Za-z0-9_-]{22,64})$/;
export const isActiveAddress = (s) => typeof s === 'string' && v3.test(s);
function parseAddress(s) {
    const parts = typeof s === 'string' && v3.exec(s);
    check(parts, 'invalid-address');
    return parts;
}
function routingHash(secret) {
    return contentDigest('unolock-receive-address-v2-secret\0' + secret, 'hex');
}
export function hashAddress(s) {
    return routingHash(parseAddress(s)[1]);
}
export async function selector(addressOrHash) {
    return typeof addressOrHash === 'string' && /^[0-9a-f]{64}$/i.test(addressOrHash) ? addressOrHash.toLowerCase() : hashAddress(addressOrHash);
}
export function addressHash(s) {
    return run(undefined, undefined, () => hashAddress(s));
}
export async function encryptionFingerprint(key) {
    check(key.length === 1568, 'key-mismatch');
    return (await contentDigest('unolock-receive-address-v2-public-key\0' + url(key), 'base64url')).slice(0, 32);
}
export async function validationFingerprint(key) {
    check(key.length === 1952, 'key-mismatch');
    return (await contentDigest('unolock-receive-address-v3-validation-key\0' + url(key), 'base64url')).slice(0, 32);
}
export async function commitments(address) {
    const parts = parseAddress(address);
    return Object.freeze({ addressHash: await routingHash(parts[1]),
        publicKeyFingerprint: parts[2], validationFingerprint: parts[3] });
}
const targets = new WeakMap();
export async function resolve(address, key) {
    const publicKey = Uint8Array.from(key);
    const binding = await commitments(address);
    check(await encryptionFingerprint(publicKey) === binding.publicKeyFingerprint, 'key-mismatch');
    return { destination: Object.freeze({ addressHash: binding.addressHash,
            validationFingerprint: binding.validationFingerprint }), key: publicKey };
}
export function bindRecipient(address, publicKey, signal) {
    return run(undefined, signal, async () => {
        const target = await resolve(address, publicKey);
        const handle = Object.freeze({ ...target.destination });
        targets.set(handle, target);
        return handle;
    }, 'invalid-address');
}
export function targetOf(handle) {
    const target = targets.get(handle);
    check(target, 'invalid-address');
    return target;
}
export function generateIdentity(signal) {
    return run(undefined, signal, async () => {
        const kem = ml_kem1024.keygen();
        const dsa = ml_dsa65.keygen();
        try {
            const address = ['ul3_' + url(random(32)), await encryptionFingerprint(kem.publicKey),
                await validationFingerprint(dsa.publicKey)].join('.');
            check(!signal?.aborted, 'cancelled');
            return { address, publicKey: kem.publicKey, validationKey: dsa.publicKey,
                signingKey: dsa.secretKey, decryptionKey: kem.secretKey, keyId: 0, replyOnly: false };
        }
        catch (error) {
            kem.secretKey.fill(0);
            dsa.secretKey.fill(0);
            throw error;
        }
    }, 'unavailable');
}
