import { check, decode, random, run, text, url, utf8 } from './internal.js';
import { decrypt, encrypt } from './crypto.js';
async function greetingKey(address, usage) {
    check(typeof address === 'string' && address.length, 'invalid-address');
    const input = utf8(address);
    try {
        const raw = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
        try {
            return await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [usage]);
        }
        finally {
            raw.fill(0);
        }
    }
    finally {
        input.fill(0);
    }
}
export function sealGreeting(address, message) {
    return run(undefined, undefined, async () => {
        const key = await greetingKey(address, 'encrypt');
        const iv = random(12);
        const bytes = utf8(message);
        try {
            return 'VX1:' + JSON.stringify({ v: 1, alg: 'AES-GCM', iv: url(iv), ct: url(await encrypt(key, iv, bytes)) });
        }
        finally {
            bytes.fill(0);
        }
    });
}
export function openGreeting(address, encoded) {
    return run(undefined, undefined, async () => {
        if (!encoded.startsWith('VX1:'))
            return encoded;
        const payload = JSON.parse(encoded.slice(4));
        const iv = decode(payload.iv);
        check(iv.length === 12);
        const bytes = await decrypt(await greetingKey(address, 'decrypt'), iv, decode(payload.ct));
        try {
            return text(bytes);
        }
        finally {
            bytes.fill(0);
        }
    });
}
