import { contentDigest } from '@techsologic/data-crypto/proofs';
import { check, validSize } from './internal.js';
export const archivePartSize = 10 * 1024 * 1024;
export const metadataLimit = 48 * 1024;
export const isDigest = (s) => typeof s === 'string' && /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(s);
export function countParts(size, partSize) {
    check(validSize(size) && validSize(partSize) && partSize <= archivePartSize &&
        (size === 0 ? partSize === 0 : partSize > 0 && partSize <= size), 'attachment-error');
    const count = size === 0 ? 1 : Math.ceil(size / partSize);
    // Bound allocations before building a manifest. Each quoted digest and separator costs 46 bytes.
    check(count <= Math.floor(metadataLimit / 46), 'limit-exceeded');
    return count;
}
export function checkParts(file) {
    const { size, partSize, partDigests } = file;
    check(partSize !== undefined && Array.isArray(partDigests) &&
        partDigests.length === countParts(size, partSize) && partDigests.every(isDigest), 'attachment-error');
}
export function partLength(size, partSize, index) {
    check(validSize(index) && index < countParts(size, partSize), 'attachment-error');
    return Math.min(partSize, size - index * partSize);
}
export async function checkPlaintext(parts, index, plaintext) {
    check(plaintext.length === partLength(parts.size, parts.partSize, index)
        && await contentDigest(plaintext, 'base64url') === parts.partDigests[index], 'attachment-error');
}
