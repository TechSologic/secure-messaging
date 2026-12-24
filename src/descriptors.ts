import { selector } from './address.js'
import { base64, check, decode, fail } from './internal.js'
import type { ArchiveBinding, MailboxOptions } from './platform-types.js'
import type { FileHeader } from './wire.js'

export function binding(f: FileHeader, composite: string, hash: string) {
  return Object.freeze({ key: composite, iv: base64(decode(f.iv)), addr: hash, v: 2 as const })
}
export type UploadBinding = ReturnType<typeof binding>

function parse(raw: string, expected: UploadBinding) {
  check(typeof raw === 'string' && raw.length, 'attachment-error')
  let archive: { t: string, arr: ArchiveBinding, m?: unknown }
  try { archive = JSON.parse(raw) }
  catch { return fail('attachment-error') }
  check(archive?.t === 'Msg' && archive.arr?.key === expected.key && archive.arr.iv === expected.iv,
    'attachment-error')
  return archive
}

/** An upload must match the writer's exact version and destination, with local metadata removed. */
export function checkUpload(raw: string, expected: UploadBinding) {
  const archive = parse(raw, expected)
  check(archive.m == null && archive.arr.v === expected.v && archive.arr.addr === expected.addr,
    'attachment-error')
}

export function checkReadPolicy(info: ArchiveBinding, policy: MailboxOptions['attachmentReads']) {
  const single = policy === 'allow-single-iv'
  check(info.addr !== undefined || single, 'attachment-error')
  check(info.v === 2 || (single && (info.v === undefined || info.v === 1)), 'attachment-error')
}

export async function readDescriptor(raw: string, expected: UploadBinding, policy: MailboxOptions['attachmentReads']) {
  const archive = parse(raw, expected)
  const { addr, v } = archive.arr
  checkReadPolicy(archive.arr, policy)
  if (addr !== undefined) check(await selector(addr) === expected.addr, 'attachment-error')
  return Object.freeze({ key: expected.key, iv: expected.iv, addr: expected.addr, ...(v !== undefined ? { v } : {}) })
}
