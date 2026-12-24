import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { contentDigest } from '@techsologic/data-crypto/proofs'
import { decode, url, utf8 } from './internal.js'
import type { Header } from './wire.js'

export async function fingerprint(key: Uint8Array) {
  return (await contentDigest(key, 'hex')).slice(0, 32)
}
function payload(header: Header, hash: string) {
  const { subject, message, msgType, timestamp } = header
  return utf8('unolock-node-report-v1\0' + hash + '\0'
    + JSON.stringify({ subject, message, msgType, timestamp, attachments: [] }))
}
export function signReport(header: Header, hash: string, keys: ReturnType<typeof ml_dsa65.keygen>) {
  const bytes = payload(header, hash)
  try {
    header.nodeReport = { version: 1, key: url(keys.publicKey), signature: url(ml_dsa65.sign(bytes, keys.secretKey)) }
  } finally { bytes.fill(0) }
}
export async function reportFingerprint(h: Header, hash: string) {
  const proof = h.nodeReport
  if (!proof || proof.version !== 1 || h.sender !== undefined || h.signature !== undefined
      || h.cmd !== undefined || h.sharedSpaceInvite !== undefined || h.spaceTransfer !== undefined
      || h.senderValidationKey !== undefined || h.msgType !== 'RECORD' || h.attachments.length
      || typeof h.subject !== 'string' || typeof h.message !== 'string' || !Number.isSafeInteger(h.timestamp)
      || typeof proof.key !== 'string' || proof.key.length !== 2603
      || typeof proof.signature !== 'string' || proof.signature.length !== 4412) return
  const bytes = payload(h, hash)
  try {
    const key = decode(proof.key)
    if (ml_dsa65.verify(decode(proof.signature), bytes, key)) return fingerprint(key)
  } catch { return }
  finally { bytes.fill(0) }
}
