class Rejection {
    reason;
    constructor(reason) {
        this.reason = reason;
    }
}
export function fail(reason) { throw new Rejection(reason); }
export function check(condition, reason = 'invalid-message') {
    if (!condition)
        fail(reason);
}
export function unwrap(result) {
    if (!result.ok)
        fail(result.reason);
    return result.value;
}
export function attempt(work, fallback = 'attachment-error') {
    try {
        return { ok: true, value: work() };
    }
    catch (error) {
        return { ok: false, reason: error instanceof Rejection ? error.reason : fallback };
    }
}
// Adapters can fail before returning a promise or reject it during I/O.
export async function callAdapter(call, fallback) {
    try {
        return await call();
    }
    catch {
        return { ok: false, reason: fallback };
    }
}
export function current(signal) {
    check(!signal.aborted, 'cancelled');
}
export async function run(closed, cancel, work, fallback = 'invalid-message') {
    const signal = closed && cancel ? AbortSignal.any([closed, cancel]) : closed ?? cancel ?? new AbortController().signal;
    try {
        current(signal);
        const value = await work(signal);
        current(signal);
        return { ok: true, value };
    }
    catch (error) {
        const reason = closed?.aborted ? 'closed' : signal.aborted ? 'cancelled'
            : error instanceof Rejection ? error.reason : fallback;
        return { ok: false, reason };
    }
}
export const utf8 = (text) => new TextEncoder().encode(text);
export const text = (bytes) => new TextDecoder().decode(bytes);
export const random = (n) => crypto.getRandomValues(new Uint8Array(n));
export const validSize = (n) => Number.isSafeInteger(n) && n >= 0;
export const isHash = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
export function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
    let at = 0;
    for (const part of parts) {
        out.set(part, at);
        at += part.length;
    }
    return out;
}
export function base64(bytes) {
    let data = '';
    for (let i = 0; i < bytes.length; i += 8192)
        data += String.fromCharCode(...bytes.subarray(i, i + 8192));
    return btoa(data);
}
export function url(bytes) {
    return base64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
export function decode(s) {
    check(typeof s === 'string' && /^[a-zA-Z0-9+/_-]*={0,2}$/.test(s));
    const data = atob(s.replaceAll('-', '+').replaceAll('_', '/'));
    const bytes = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++)
        bytes[i] = data.charCodeAt(i);
    return bytes;
}
