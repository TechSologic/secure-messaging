import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { contentDigest } from '@techsologic/data-crypto/proofs';
import { commitments, isActiveAddress, resolve, validationFingerprint } from './address.js';
import { Buffer } from 'buffer';
import { callAdapter, check, current, decode, fail, unwrap, url, utf8, validSize } from './internal.js';
function signedBytes(header) {
    const { signature, kid, ...fields } = header;
    return utf8(JSON.stringify(fields));
}
function validSignature(signature, bytes, key) {
    try {
        const sig = decode(signature);
        return sig.length === 3309 && ml_dsa65.verify(sig, bytes, key);
    }
    catch {
        return false;
    }
}
// This proof uses the wire format's text conversion, including byte-limited padding.
// The browser adapter and Node each use the same Buffer implementation as their readers.
function proofSeed(secret) {
    const copy = Buffer.from(secret);
    let input;
    try {
        input = copy.toString();
    }
    finally {
        copy.fill(0);
    }
    const length = Math.ceil(input.length / 4) * 4;
    if (length === input.length)
        return input.replaceAll('-', '+').replaceAll('_', '/');
    const padded = Buffer.alloc(length);
    try {
        padded.write(input);
        padded.fill(0x3d, input.length);
        return padded.toString().replaceAll('-', '+').replaceAll('_', '/');
    }
    finally {
        padded.fill(0);
    }
}
async function withSigner(source, store, signal, use) {
    check(isActiveAddress(source.address), 'invalid-address');
    check(source.kind === 'address' || source.kind === 'identity');
    current(signal);
    const keys = unwrap(await callAdapter(() => store.signingKeys(Object.freeze({ ...source }), signal), 'key-unavailable'));
    try {
        current(signal);
        check(keys.address === source.address && validSize(keys.keyId), 'key-mismatch');
        const { destination: binding } = await resolve(source.address, keys.publicKey);
        check(await validationFingerprint(keys.validationKey) === binding.validationFingerprint, 'key-mismatch');
        current(signal);
        return await use(keys, binding.addressHash);
    }
    finally {
        keys.signingKey.fill(0);
    }
}
/** Reject an unavailable or mismatched sender before handing any data to the upload adapter. */
export function authorizeUpload(source, store, signal) {
    return withSigner(source, store, signal, async (keys) => {
        let publicKey;
        try {
            publicKey = ml_dsa65.getPublicKey(keys.signingKey);
        }
        catch {
            return fail('key-mismatch');
        }
        check(publicKey.length === keys.validationKey.length &&
            publicKey.every((b, i) => b === keys.validationKey[i]), 'key-mismatch');
    });
}
export function sign(header, source, destination, store, signal) {
    return withSigner(source, store, signal, async (keys, addressHash) => {
        check(header.sender === source.address, 'key-mismatch');
        if (source.kind === 'address')
            header.senderValidationKey = url(keys.validationKey);
        header.replyProof = await contentDigest(proofSeed(keys.signingKey) + destination, 'base64url');
        current(signal);
        const bytes = signedBytes(header);
        try {
            const signature = ml_dsa65.sign(bytes, keys.signingKey);
            check(ml_dsa65.verify(signature, bytes, keys.validationKey), 'key-mismatch');
            header.signature = url(signature);
            header.kid = keys.keyId;
        }
        finally {
            bytes.fill(0);
        }
        return source.kind === 'address' && keys.replyOnly ? addressHash : undefined;
    });
}
export async function verify(header, directory, signal) {
    const { signature, sender, senderValidationKey: embedded } = header;
    if (signature === undefined)
        return 'unsigned';
    if (!sender || !isActiveAddress(sender))
        return 'verification-unavailable';
    check(typeof signature === 'string' && signature.length > 0, 'invalid-signature');
    const { addressHash, validationFingerprint: expected } = await commitments(sender);
    const bytes = signedBytes(header);
    try {
        if (embedded !== undefined) {
            try {
                check(typeof embedded === 'string' && embedded.length <= 4096);
                const key = decode(embedded);
                check(url(key) === embedded && await validationFingerprint(key) === expected);
                check(validSignature(signature, bytes, key));
                return 'verified';
            }
            catch {
                return fail('invalid-signature');
            }
        }
        current(signal);
        const result = await callAdapter(() => directory.verificationKeys({ addressHash, validationFingerprint: expected }, header.kid ?? 0, signal), 'verification-unavailable');
        current(signal);
        if (!result.ok)
            return 'verification-unavailable';
        let matched = false;
        for (const candidate of result.value) {
            const key = Uint8Array.from(candidate);
            if (key.length !== 1952 || await validationFingerprint(key) !== expected)
                continue;
            matched = true;
            if (validSignature(signature, bytes, key))
                return 'verified';
        }
        check(!matched, 'invalid-signature');
        return 'verification-unavailable';
    }
    finally {
        bytes.fill(0);
    }
}
