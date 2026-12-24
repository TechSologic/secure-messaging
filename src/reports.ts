/** @techsologic/secure-messaging/reports • delivery of signed service reports */
import type { Destination, PreparedMessage, Task, Text } from './types.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { commitments, encryptionFingerprint, validationFingerprint } from './address.js'
import { encapsulate } from './crypto.js'
import { prepare } from './delivery.js'
import { callAdapter, check, current, isHash, run, unwrap } from './internal.js'
import { fingerprint, signReport } from './report-proof.js'
import type { Header } from './wire.js'

export interface ReportDestination extends Destination { readonly publicKeyFingerprint: string }
export interface ReportKeys {
  readonly publicKey: Uint8Array
  readonly validationKeys: readonly Uint8Array[]
}
export interface ReportKeyStore {
  /** Supply a one-use copy. Seed handling and report signing stay inside the package. */
  loadSeed(signal: AbortSignal): Task<Uint8Array>
}
export interface Reporter {
  fingerprint(signal?: AbortSignal): Task<string>
  /** Check both commitments. The report carries no contact or command authority. */
  seal(to: ReportDestination, keys: ReportKeys, report: Text & { readonly timestamp: number }, signal?: AbortSignal): Task<PreparedMessage>
}

export function reportDestination(address: string): Task<ReportDestination> {
  return run(undefined, undefined, () => commitments(address))
}

async function loadKeys(store: ReportKeyStore, signal: AbortSignal) {
  const seed = unwrap(await callAdapter(() => store.loadSeed(signal), 'key-unavailable'))
  try {
    current(signal)
    return ml_dsa65.keygen(seed)
  } finally { seed.fill(0) }
}

export function createReporter(store: ReportKeyStore, closed: AbortSignal): Reporter {
  const reporter: Reporter = {
    fingerprint(signal) {
      return run(closed, signal, async active => {
        const keys = await loadKeys(store, active)
        try { return await fingerprint(keys.publicKey) }
        finally { keys.secretKey.fill(0) }
      })
    },
    seal(to, keys, report, signal) {
      return run(closed, signal, async active => {
        const { addressHash, publicKeyFingerprint, validationFingerprint: expected } = to
        const { timestamp, body, subject } = report
        check(isHash(addressHash) && typeof body === 'string' && Number.isSafeInteger(timestamp))
        const publicKey = Uint8Array.from(keys.publicKey)
        check(await encryptionFingerprint(publicKey) === publicKeyFingerprint, 'key-mismatch')
        let matches = false
        for (const key of keys.validationKeys) {
          if (await validationFingerprint(key) === expected) { matches = true; break }
        }
        check(matches, 'key-mismatch')
        current(active)
        const header: Header = { subject, message: JSON.stringify({ ops: [{ insert: body + '\n' }] }),
          msgType: 'RECORD', timestamp, attachments: [] }
        const signing = await loadKeys(store, active)
        try { signReport(header, addressHash, signing) }
        finally { signing.secretKey.fill(0) }
        return prepare(header, Object.freeze({ addressHash, validationFingerprint: expected }),
          'anonymous', await encapsulate(publicKey, false), closed)
      })
    }
  }
  return Object.freeze(reporter)
}
