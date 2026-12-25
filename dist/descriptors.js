import { base64, check, decode, fail } from './internal.js';
export function binding(f, composite, hash) {
    return Object.freeze({ key: composite, iv: base64(decode(f.iv)), addr: hash, v: 2 });
}
/** Check the sealed file and inbox binding. Published uploads must omit local metadata. */
export function checkDescriptor(raw, expected, usage) {
    check(typeof raw === 'string' && raw.length, 'attachment-error');
    let archive;
    try {
        archive = JSON.parse(raw);
    }
    catch {
        return fail('attachment-error');
    }
    check(archive?.t === 'Msg' && archive.arr?.key === expected.key && archive.arr.iv === expected.iv
        && archive.arr.v === expected.v && archive.arr.addr === expected.addr, 'attachment-error');
    if (usage === 'upload')
        check(archive.m == null, 'attachment-error');
}
