// These invalid calls must fail compilation. No cryptographic operations run.
import {
  sealAnonymous, type Command, type Incoming, type Mailbox, type OutgoingFile,
  type PreparedMessage, type Recipient, type VerifiedCommand, type VerifiedMessage
} from '@techsologic/secure-messaging'
import type { ArchiveBinding, SavedAttachment } from '@techsologic/secure-messaging/platform'

declare function store(info: ArchiveBinding): void
// @ts-expect-error A saved attachment needs its destination hash.
store({ key: 'key', iv: 'iv', v: 2 })
// @ts-expect-error The binding requires an explicit version.
store({ key: 'key', iv: 'iv', addr: 'hash' })
// @ts-expect-error Only counter-based version 2 attachments are supported.
store({ key: 'key', iv: 'iv', addr: 'hash', v: 1 })

declare const mail: Mailbox
declare const to: Recipient, incoming: Incoming, prepared: PreparedMessage
declare const file: OutgoingFile, command: Command
declare const binding: ArchiveBinding
declare function restore(input: SavedAttachment): void
// @ts-expect-error Public routing data alone cannot authenticate saved content.
restore(binding)
restore({ ...binding, sealedHeader: incoming.sealedHeader })
declare function authorize(item: VerifiedCommand): Promise<boolean>
const text = { subject: 'Subject', body: 'Text' }
const signed = { from: 'selected-address', to, ...text }

// @ts-expect-error A display string cannot stand in for a checked recipient.
mail.seal({ ...signed, to: 'address' })
// @ts-expect-error A structural copy of routing fields has no recipient binding.
mail.seal({ ...signed, to: { addressHash: 'a', validationFingerprint: 'b' } })
// @ts-expect-error A signed send needs an explicitly selected source.
mail.seal({ to, ...text })
// @ts-expect-error An anonymous send cannot claim a source, even via a variable.
sealAnonymous(signed)
// @ts-expect-error Anonymous sends cannot submit commands.
sealAnonymous({ to, ...text, command })
const disguised = { to, ...text, sender: 'display-name' }
// @ts-expect-error A claimed sender in a prebuilt object is not accepted.
sealAnonymous(disguised)
const commandAsNote = { ...signed, command }
// @ts-expect-error A normal send cannot smuggle a command through a prebuilt object.
mail.seal(commandAsNote)
const redirected = { ...signed, recipientHash: 'different-inbox' }
// @ts-expect-error The application cannot set the signed recipient audience.
mail.seal(redirected)
const swappedKey = { ...signed, recipientKeyFingerprint: 'different-key' }
// @ts-expect-error The application cannot set the signed encryption-key audience.
mail.seal(swappedKey)
// @ts-expect-error A command must choose the signing role.
mail.sealCommand({ from: signed.from, to, command })
// @ts-expect-error A reply requires a verified message from this mailbox.
mail.reply(incoming, text)
// @ts-expect-error No signing key on the ordinary application interface.
mail.seal({ ...signed, signingKey: new Uint8Array() })
// @ts-expect-error No attachment key on the writer.
file.aesKey
// @ts-expect-error The caller cannot specify a part counter.
file.encryptNext(new Uint8Array(), 3)
// @ts-expect-error A prepared message has no public mutable copy of the sealed header.
prepared.header
// @ts-expect-error No destination parameter at delivery time.
prepared.deliver('different-address')

export async function receive() {
  const result = await mail.open(incoming)
  if (!result.ok) {
    // @ts-expect-error Failure never releases a message.
    return result.value
  }
  const item = result.value
  if (item.kind === 'command') {
    await authorize(item)
    // @ts-expect-error Commands are outside ordinary conversation replies.
    return mail.reply(item, text)
  }
  if (item.kind === 'verified') {
    const original: VerifiedMessage = item
    // @ts-expect-error An ordinary signed message cannot serve as a command.
    await authorize(original)
    // @ts-expect-error A prebuilt draft cannot supply either side of the reply route.
    await mail.reply(original, signed)
    // @ts-expect-error Replies cannot be redirected by the caller.
    return mail.reply(original, { ...text, to })
  }
  // @ts-expect-error A claimed sender is not a verified sender.
  item.sender
  // @ts-expect-error An unsigned or unavailable sender cannot authorize a command.
  await authorize(item)
  // @ts-expect-error An unverified message cannot supply a trusted reply route.
  return mail.reply(item, text)
}
