import { targetOf, type Target } from './address.js'
import { grantData } from './attachments.js'
import { encapsulate, encrypt } from './crypto.js'
import { prepare } from './delivery.js'
import { check, current, decode, random, run, url, validSize } from './internal.js'
import { resolveMimeType } from './mime.js'
import { sign } from './signatures.js'
import { checkMetadata, checkText, frame } from './wire.js'
import type { Header, FileHeader } from './wire.js'
import type { MailboxOptions } from './platform-types.js'
import type {
  AnonymousDraft, Attachment, Command, CommandDraft, Draft, FileDraft, PreparedMessage, Task
} from './types.js'

function validateDraft(draft: Draft | AnonymousDraft | FileDraft, anonymous = false) {
  checkText(draft.subject, draft.body)
  for (const field of ['sender', 'command', 'cmd', 'signature', 'senderValidationKey', 'replyProof', 'kid',
    'nodeReport', 'sharedSpaceInvite', 'msgType']) check(!(field in draft))
  if (anonymous) check(!('from' in draft) && (!draft.kind || draft.kind === 'message'))
  if (draft.kind === 'transfer') {
    check(draft.attachments.length === 1 && (draft.password === undefined || typeof draft.password === 'string'))
  } else check(draft.kind === undefined || draft.kind === 'message' || draft.kind === 'checklist')
  checkMetadata(draft.attachments ?? [])
}

function metadata(f: Attachment, anonymous: boolean): FileHeader {
  const { name, size, type, access } = f
  check(!anonymous || access === undefined)
  return { name, size, type: resolveMimeType(type, name), iv: url(random(12)), encryptedLen: size,
    ...(access === undefined ? {} : { managedArchiveAccess: grantData(access) }) }
}
function ordinary(draft: Draft | AnonymousDraft, sender?: string): Header {
  const anonymous = sender === undefined
  validateDraft(draft, anonymous)
  const attachments = (draft.attachments ?? []).map(f => metadata(f, anonymous))
  if (anonymous) {
    return { subject: draft.subject, message: draft.body, msgType: 'RECORD', timestamp: Date.now(), attachments }
  }
  const transfer = draft.kind === 'transfer'
  return { subject: draft.subject, message: draft.body,
    msgType: transfer ? 'SPACE_TRANSFER' : draft.kind === 'checklist' ? 'CHECKBOX' : 'RECORD',
    sender, timestamp: Date.now(), replyProof: '', attachments,
    ...(transfer && draft.password !== undefined ? { spaceTransfer: { password: draft.password } } : {}) }
}

export function sealAnonymous(draft: AnonymousDraft, signal?: AbortSignal): Task<PreparedMessage> {
  return run(undefined, signal, async active => {
    const target = targetOf(draft.to)
    const header = ordinary(draft)
    const keys = await encapsulate(target.key, false)
    current(active)
    return prepare(header, target.destination, 'anonymous', keys)
  })
}

export function parseCommand(json: string): Command {
  const command: Command = JSON.parse(json)
  check(command && Number.isSafeInteger(command.id) && typeof command.type === 'string'
    && command.type.length && typeof command.response === 'boolean')
  return command
}

function commandHeader(draft: CommandDraft): Header {
  const cmd = JSON.stringify(draft.command)
  const { type, data } = parseCommand(cmd)
  const invitation = type === 'SPACE_SHARE_INVITE'
  const subject = invitation && data && typeof data === 'object' && 'spaceName' in data
    ? String(data.spaceName || '') : ''
  return { sender: draft.from.address, subject, message: '', msgType: invitation ? 'SPACE_SHARE' : 'C2',
    replyProof: '', timestamp: Date.now(), attachments: [], cmd,
    ...(invitation ? { sharedSpaceInvite: data } : {}) }
}

async function signed(options: MailboxOptions, source: CommandDraft['from'], target: Target,
                      header: Header, signal: AbortSignal) {
  const reply = await sign(header, source, target.destination.addressHash, options.keys, signal)
  const keys = await encapsulate(target.key, !!header.attachments.length && options.workerKeyTransport === 'jwk')
  current(signal)
  return prepare(header, target.destination, header.cmd ? 'command' : 'message', keys, options.closed, reply)
}

export function compose(options: MailboxOptions, from: string, target: Target, draft: Draft, signal: AbortSignal) {
  check(typeof from === 'string', 'invalid-address')
  return signed(options, { kind: 'address', address: from }, target, ordinary(draft, from), signal)
}
export function composeCommand(options: MailboxOptions, draft: CommandDraft, signal: AbortSignal) {
  return signed(options, { ...draft.from }, targetOf(draft.to), commandHeader(draft), signal)
}

export async function portable(options: MailboxOptions, from: string, target: Target, draft: FileDraft,
                               signal: AbortSignal) {
  check(typeof from === 'string' && (draft.kind === undefined || draft.kind === 'message' || draft.kind === 'checklist'))
  const header = ordinary(draft, from)
  const files = (draft.attachments ?? []).map(file => {
    check(!('access' in file))
    check(file.bytes instanceof Uint8Array && validSize(file.size) && file.bytes.length === file.size)
    return file.bytes
  })
  const { key, composite } = await encapsulate(target.key, false)
  const encrypted = []
  for (const [i, file] of files.entries()) {
    current(signal)
    const meta = header.attachments[i]!
    const iv = decode(meta.iv)
    const bytes = await encrypt(key, iv, file)
    meta.encryptedLen = bytes.length
    encrypted.push(bytes)
  }
  await sign(header, { kind: 'address', address: from }, target.destination.addressHash, options.keys, signal)
  return frame(header, key, composite, encrypted)
}
