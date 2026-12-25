import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { encryptionFingerprint } from './address.js';
import { decapsulate, matchesOwner } from './crypto.js';
import { callAdapter, check, current, fail, unwrap } from './internal.js';
/** Select only by authenticated content. Only return the corresponding payload key. */
export async function selectRecipientKey(options, request, signal, authenticate) {
    current(signal);
    const { recipientHash, composite, usage } = request;
    const candidates = unwrap(await callAdapter(() => options.keys.decryptionKeys(recipientHash, signal), 'key-unavailable'));
    try {
        current(signal);
        check(candidates.length > 0, 'key-unavailable');
        const exportable = usage !== 'portable' && options.workerKeyTransport === 'jwk';
        for (const { privateKey, owner } of candidates) {
            current(signal);
            let keyFor;
            try {
                keyFor = await decapsulate(composite, privateKey, exportable);
            }
            catch {
                continue;
            }
            current(signal);
            const candidate = await keyFor(usage === 'attachment' ? 'anonymous' : 'header');
            const result = await authenticate(candidate);
            if (!result)
                continue;
            const key = usage === 'attachment' ? candidate : await keyFor(result.payload);
            const local = usage === 'inbox' && owner && matchesOwner(privateKey, owner.publicKey)
                ? { address: owner.address, publicKey: Uint8Array.from(owner.publicKey) } : undefined;
            const recipientKeyFingerprint = usage !== 'attachment'
                ? await encryptionFingerprint(ml_kem1024.getPublicKey(privateKey)) : undefined;
            return { key, owner: local, verified: result.value, recipientKeyFingerprint };
        }
        fail(usage === 'attachment' ? 'attachment-error' : 'invalid-message');
    }
    finally {
        for (const candidate of candidates)
            candidate.privateKey.fill(0);
    }
}
