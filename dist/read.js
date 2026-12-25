import { hashAddress, isActiveAddress, resolve, selector } from './address.js';
import { contentDigest } from '@techsologic/data-crypto/proofs';
import { reader } from './attachments.js';
import { binding, checkDescriptor } from './descriptors.js';
import { decrypt } from './crypto.js';
import { check, decode, fail, run, url } from './internal.js';
import { reportFingerprint } from './report-proof.js';
import { verify } from './signatures.js';
import { inboxFrame, openFrame, parseCommand, parseFrame } from './wire.js';
function fields({ timestamp, subject, message }) {
    return { timestamp, subject, body: message };
}
function messageKind(type) {
    check(type === 'RECORD' || type === 'CHECKBOX');
    return type === 'CHECKBOX' ? 'checklist' : 'message';
}
function content(header) {
    if (header.msgType === 'SPACE_TRANSFER') {
        const password = header.spaceTransfer?.password;
        check(password === undefined || typeof password === 'string');
        return Object.freeze({ kind: 'transfer', ...(password === undefined ? {} : { password }) });
    }
    return Object.freeze({ kind: messageKind(header.msgType) });
}
export async function receive(options, input, routes, signal) {
    const { sealedHeader } = input;
    const descriptors = [...input.descriptors];
    const recipientHash = await selector(input.recipientHash);
    const data = inboxFrame(sealedHeader);
    const { header, key, owner } = await openFrame(options, data, recipientHash, signal);
    const kind = await verify(header, options.directory, signal);
    const { sender } = header;
    if (header.cmd !== undefined) {
        if (kind === 'verification-unavailable')
            return fail('verification-unavailable');
        check(kind === 'verified' && sender, 'unverified-command');
        check(!descriptors.length && !header.attachments.length);
        const command = parseCommand(header.cmd);
        return Object.freeze({ kind: 'command', sender, command, timestamp: header.timestamp });
    }
    check(descriptors.length === header.attachments.length, 'attachment-error');
    const attachments = [];
    const composite = url(data.composite);
    for (const [i, f] of header.attachments.entries()) {
        const descriptor = descriptors[i];
        const info = binding(f, composite, recipientHash);
        checkDescriptor(descriptor, info, 'read');
        attachments.push(reader(f, descriptor, key, info, options.closed, kind === 'verified'));
    }
    const message = { ...fields(header), content: content(header), attachments: Object.freeze(attachments) };
    if (kind === 'verified' && sender) {
        const item = Object.freeze({ ...message, kind, sender });
        if (owner && isActiveAddress(owner.address) && await hashAddress(owner.address) === recipientHash) {
            const { address, publicKey } = owner;
            await resolve(address, publicKey);
            routes.set(item, { from: address, to: sender });
        }
        return item;
    }
    check(kind !== 'verified');
    const proof = await reportFingerprint(header, recipientHash);
    return Object.freeze({ ...message, kind, ...(typeof sender === 'string' ? { claimedSender: sender } : {}),
        ...(proof ? { reportFingerprint: proof } : {}) });
}
export async function readFile(options, bytes, signal) {
    // Validate lengths against the supplied view before allocating the retained copy.
    const view = parseFrame(bytes, true);
    const data = { iv: Uint8Array.from(view.iv), ciphertext: Uint8Array.from(view.ciphertext),
        composite: Uint8Array.from(view.composite), payload: Uint8Array.from(view.payload) };
    const { header, key } = await openFrame(options, data, undefined, signal);
    const fileKind = messageKind(header.msgType);
    const kind = await verify(header, options.directory, signal);
    let offset = 0;
    const attachments = header.attachments.map(({ name, type, size, iv, encryptedLen, digest }) => {
        check(encryptedLen === size + 16 && offset + encryptedLen <= data.payload.length, 'attachment-error');
        const part = data.payload.subarray(offset, offset + encryptedLen);
        offset += encryptedLen;
        return Object.freeze({ name, type, size, read(cancel) {
                return run(options.closed, cancel, async () => {
                    const plaintext = await decrypt(key, decode(iv), part);
                    try {
                        if (digest !== undefined)
                            check(await contentDigest(plaintext, 'base64url') === digest, 'attachment-error');
                        return plaintext;
                    }
                    catch (error) {
                        plaintext.fill(0);
                        throw error;
                    }
                }, 'attachment-error');
            } });
    });
    check(offset === data.payload.length, 'attachment-error');
    const author = kind === 'verified' ? { kind, sender: header.sender }
        : { kind, ...(typeof header.sender === 'string' ? { claimedSender: header.sender } : {}) };
    return Object.freeze({ ...fields(header), kind: fileKind,
        author: Object.freeze(author), attachments: Object.freeze(attachments) });
}
