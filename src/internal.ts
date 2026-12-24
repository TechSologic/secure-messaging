import type { Failure, Result, Task } from './types.js'

class Rejection {
  constructor(readonly reason: Failure) {}
}

export function fail(reason: Failure): never { throw new Rejection(reason) }

export function check(condition: unknown, reason: Failure = 'invalid-message'): asserts condition {
  if (!condition) fail(reason)
}

export function unwrap<T>(result: Result<T>): T {
  if (!result.ok) fail(result.reason)
  return result.value
}

export function attempt<T>(work: () => T, fallback: Failure = 'attachment-error'): Result<T> {
  try { return { ok: true, value: work() } }
  catch (error) { return { ok: false, reason: error instanceof Rejection ? error.reason : fallback } }
}

// Adapters can fail before returning a promise or reject it during I/O.
export async function callAdapter<T>(call: () => Task<T>, fallback: Failure): Task<T> {
  try { return await call() }
  catch { return { ok: false, reason: fallback } }
}

export function current(signal: AbortSignal) {
  check(!signal.aborted, 'cancelled')
}

export async function run<T>(
  closed: AbortSignal | undefined, cancel: AbortSignal | undefined,
  work: (signal: AbortSignal) => Promise<T>, fallback: Failure = 'invalid-message'
): Task<T> {
  const signal = closed && cancel ? AbortSignal.any([closed, cancel]) : closed ?? cancel ?? new AbortController().signal
  try {
    current(signal)
    const value = await work(signal)
    current(signal)
    return { ok: true, value }
  } catch (error) {
    const reason = closed?.aborted ? 'closed' : signal.aborted ? 'cancelled'
      : error instanceof Rejection ? error.reason : fallback
    return { ok: false, reason }
  }
}

export const utf8 = (text: string) => new TextEncoder().encode(text)
export const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes)
export const random = (n: number) => crypto.getRandomValues(new Uint8Array(n))
export const validSize = (n: number) => Number.isSafeInteger(n) && n >= 0
export const isHash = (s: string) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s)

export function concat(...parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0))
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}

export function base64(bytes: Uint8Array) {
  let data = ''
  for (let i = 0; i < bytes.length; i += 8192) data += String.fromCharCode(...bytes.subarray(i, i + 8192))
  return btoa(data)
}
export function url(bytes: Uint8Array) {
  return base64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}
export function decode(s: string): Uint8Array<ArrayBuffer> {
  check(typeof s === 'string' && /^[a-zA-Z0-9+/_-]*={0,2}$/.test(s))
  const data = atob(s.replaceAll('-', '+').replaceAll('_', '/'))
  const bytes = new Uint8Array(data.length)
  for (let i = 0; i < data.length; i++) bytes[i] = data.charCodeAt(i)
  return bytes
}
