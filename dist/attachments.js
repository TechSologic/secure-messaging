import { decryptAttachmentPart, encryptAttachmentPart, exportAttachmentKey, receiveAttachmentKey } from '@techsologic/data-crypto/attachments';
import { contentDigest } from '@techsologic/data-crypto/proofs';
import { attempt, check, current, decode, isHash, run, unwrap, url } from './internal.js';
import { inboxFrame, openFrame } from './wire.js';
import { checkParts, checkPlaintext, partLength } from './parts.js';
import { verify } from './signatures.js';
import { binding } from './descriptors.js';
import { compositeSize } from './crypto.js';
import { selectRecipientKey } from './recipient-keys.js';
const grants = new WeakMap();
function makeGrant(material) {
    check(material && typeof material === 'object' && !Array.isArray(material), 'attachment-error');
    const handle = Object.freeze({});
    grants.set(handle, JSON.parse(JSON.stringify(material)));
    return handle;
}
export const wrapGrant = (material) => attempt(() => makeGrant(material));
export function grantData(grant) {
    check(grants.has(grant), 'attachment-error');
    return structuredClone(grants.get(grant));
}
const states = new WeakMap();
function stateOf(file) {
    const state = states.get(file);
    check(state, 'attachment-error');
    check(!state.closed.aborted, 'closed');
    return state;
}
export function readGrant(file) {
    return attempt(() => {
        check(stateOf(file).usage === 'decrypt' && file.access, 'attachment-error');
        return grantData(file.access);
    });
}
export function archiveInfo(file) {
    return attempt(() => {
        const state = stateOf(file);
        check(state.usage === 'encrypt', 'attachment-error');
        return { ...state.info };
    });
}
export function multipartInfo(file) {
    return attempt(() => {
        const info = unwrap(archiveInfo(file));
        return { key: info.key, iv: url(decode(info.iv)), fileSize: file.size };
    });
}
export function writer(metadata, index, key, info, closed, signed) {
    const { name, type, size } = metadata;
    const file = Object.freeze({
        name, type, size, index,
        encryptNext(bytes, signal) {
            return writePart(file, undefined, bytes, signal);
        }
    });
    states.set(file, { key, info, closed, usage: 'encrypt', mode: 'new', counter: 0, offset: 0, busy: false,
        ...(signed ? { digests: [] } : {}) });
    closed.addEventListener('abort', () => states.delete(file), { once: true });
    return file;
}
/** Observe the trusted source part before its bytes are handed to the encryption worker. */
export function recordWorkerPart(file, index, plaintext, signal) {
    return writePart(file, index, plaintext, signal);
}
function writePart(file, index, plaintext, signal) {
    const state = states.get(file);
    return run(state?.closed, signal, async (active) => {
        check(state?.usage === 'encrypt' && !state.busy, 'attachment-error');
        if (index === undefined)
            check(state.mode === 'new' || state.mode === 'inline', 'attachment-error');
        else
            check(state.mode === 'worker' && state.digests && index === state.counter, 'attachment-error');
        check(plaintext instanceof Uint8Array && (plaintext.length > 0 || file.size === 0)
            && state.offset + plaintext.length <= file.size, 'attachment-error');
        if (index === undefined)
            state.mode = 'inline';
        state.busy = true;
        const length = plaintext.length;
        try {
            if (state.digests) {
                state.partSize ??= length;
                check(length === partLength(file.size, state.partSize, state.counter), 'attachment-error');
            }
            // Both Web Crypto calls snapshot the same source before the first await.
            const [result, digest] = await Promise.all([
                index === undefined ? encryptAttachmentPart(state.key, state.info, state.counter, plaintext) : undefined,
                state.digests ? contentDigest(plaintext, 'base64url') : undefined
            ]);
            current(active);
            if (result)
                check(result.ok, 'attachment-error');
            if (digest)
                state.digests.push(digest);
            state.counter++;
            state.offset += length;
            if (state.offset === file.size)
                state.mode = 'complete';
            return result?.value;
        }
        catch (error) {
            // A started encryption consumes the counter even if its caller cancels.
            states.delete(file);
            throw error;
        }
        finally {
            state.busy = false;
        }
    }, 'attachment-error');
}
export function finish(file) {
    const state = stateOf(file);
    check(state.usage === 'encrypt' && state.mode === 'complete' && !state.busy, 'attachment-error');
    states.delete(file);
    if (state.digests) {
        check(state.partSize !== undefined && state.offset === file.size, 'attachment-error');
        return { partSize: state.partSize, partDigests: state.digests };
    }
}
function manifest(metadata) {
    checkParts(metadata);
    const { size, partSize, partDigests } = metadata;
    return Object.freeze({ size, partSize, partDigests: Object.freeze([...partDigests]) });
}
async function decryptPart(key, info, parts, index, bytes, signal) {
    check(Number.isInteger(index) && index >= 0 && index <= 0xffffffff, 'attachment-error');
    if (parts)
        check(bytes.length === partLength(parts.size, parts.partSize, index) + 16, 'attachment-error');
    const result = await decryptAttachmentPart(key, info, index, bytes);
    check(result.ok, 'attachment-error');
    try {
        if (parts)
            await checkPlaintext(parts, index, result.value);
        current(signal);
        return result.value;
    }
    catch (error) {
        result.value.fill(0);
        throw error;
    }
}
/** Use only with the matching key, binding and manifest supplied by transferVerified. */
export function decryptVerifiedPart(key, info, parts, index, bytes, signal) {
    return run(undefined, signal, async (active) => {
        checkParts(parts);
        return decryptPart(key, info, parts, index, bytes, active);
    }, 'attachment-error');
}
export function reader(metadata, descriptor, key, info, closed, verified) {
    const { name, type, size, managedArchiveAccess } = metadata;
    const parts = metadata.partDigests && manifest(metadata);
    const file = {
        name, type, size, descriptor,
        ...(parts ? { partSize: parts.partSize, partCount: parts.partDigests.length } : {}),
        ...(managedArchiveAccess != null ? { access: makeGrant(managedArchiveAccess) } : {}),
        decryptPart(index, bytes, signal) {
            return run(closed, signal, active => decryptPart(key, info, parts, index, bytes, active), 'attachment-error');
        }
    };
    states.set(file, { key, info, closed, usage: 'decrypt', verified, busy: false, ...(parts ? { parts } : {}) });
    return Object.freeze(file);
}
async function transfer(state, worker, signal) {
    const { info, key, usage } = state;
    current(signal);
    let material = key;
    if (!worker.acceptsKeyHandle) {
        check(key.extractable, 'attachment-error');
        material = await exportAttachmentKey(key);
    }
    else if (key.extractable) {
        material = await receiveAttachmentKey(await exportAttachmentKey(key), usage, false);
    }
    current(signal);
    if (state.parts) {
        check(worker.transferVerified, 'attachment-error');
        unwrap(await worker.transferVerified(info, material, state.parts, signal));
    }
    else
        unwrap(await worker.transfer(info, usage, material, signal));
}
export function attachWorker(file, worker, signal) {
    const state = states.get(file);
    return run(state?.closed, signal, async (active) => {
        check(state && !state.busy, 'attachment-error');
        if (state.usage === 'encrypt') {
            check(state.mode === 'new', 'attachment-error');
            state.mode = 'worker';
        }
        else if (state.parts)
            check(state.verified, 'verification-unavailable');
        state.busy = true;
        try {
            await transfer(state, worker, active);
            current(active);
            if (state.usage === 'encrypt' && !state.digests)
                state.mode = 'complete';
        }
        catch (error) {
            if (state.usage === 'encrypt')
                states.delete(file);
            throw error;
        }
        finally {
            state.busy = false;
        }
    }, 'attachment-error');
}
export async function reopen(options, input, worker, signal) {
    const { key: encoded, iv, addr, v, sample, sealedHeader } = input;
    check(v === 2 && isHash(addr), 'attachment-error');
    const info = Object.freeze({ key: encoded, iv, addr, v });
    const composite = decode(info.key);
    check(composite.length === compositeSize && decode(info.iv).length === 12, 'attachment-error');
    if (sample)
        check(Number.isInteger(sample.index) && sample.index >= 0 && sample.index <= 0xffffffff, 'attachment-error');
    if (sealedHeader !== undefined) {
        const data = inboxFrame(sealedHeader);
        check(url(data.composite) === encoded, 'attachment-error');
        const { header, key } = await openFrame(options, data, addr, signal);
        const kind = await verify(header, options.directory, signal);
        check(kind !== 'verification-unavailable', 'verification-unavailable');
        check(header.cmd === undefined, 'attachment-error');
        const matching = header.attachments.filter(f => binding(f, encoded, addr).iv === iv);
        check(matching.length === 1, 'attachment-error');
        const parts = kind === 'verified' ? manifest(matching[0]) : undefined;
        if (sample)
            (await decryptPart(key, info, parts, sample.index, sample.bytes, signal)).fill(0);
        return transfer({ key, usage: 'decrypt', info, ...(parts ? { parts } : {}) }, worker, signal);
    }
    check(sample, 'key-unavailable');
    const { key } = await selectRecipientKey(options, { recipientHash: addr, composite, usage: 'attachment' }, signal, async (candidate) => {
        const part = await decryptAttachmentPart(candidate, info, sample.index, sample.bytes);
        if (!part.ok)
            return;
        part.value.fill(0);
        return { value: true, payload: 'anonymous' };
    });
    await transfer({ key, usage: 'decrypt', info }, worker, signal);
}
