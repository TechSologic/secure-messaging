import { base64, check, decode, fail } from './internal.js'
import type { ArchiveBinding } from './platform-types.js'
import type { FileHeader } from './wire.js'

export function binding(f: FileHeader, composite: string, hash: string): ArchiveBinding {
  return Object.freeze({ key: composite, iv: base64(decode(f.iv)), addr: hash, v: 2 })
}

/** Check the sealed file and inbox binding. Published uploads must omit local metadata. */
export function checkDescriptor(raw: string, expected: ArchiveBinding, usage: 'upload' | 'read') {
  check(typeof raw === 'string' && raw.length, 'attachment-error')
  let archive: { t: string, arr: ArchiveBinding, m?: unknown }
  try { archive = JSON.parse(raw) }
  catch { return fail('attachment-error') }
  check(archive?.t === 'Msg' && archive.arr?.key === expected.key && archive.arr.iv === expected.iv
    && archive.arr.v === expected.v && archive.arr.addr === expected.addr, 'attachment-error')
  if (usage === 'upload') check(archive.m == null, 'attachment-error')
}
