import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { createMailbox } from '@techsologic/secure-messaging'
import { reopenAttachment } from '@techsologic/secure-messaging/platform'
import { decryptAttachmentPart } from '@techsologic/data-crypto/attachments'
import { bad, descriptor, note, ok, plainFixture, raw, value } from './support.mjs'

const data = JSON.parse(readFileSync(new URL('./fixtures/messages.json', import.meta.url), 'utf8'))
const keys = ml_kem1024.keygen(new Uint8Array(64).fill(7))
function receiver() {
  return createMailbox({ closed: new AbortController().signal,
    keys: { async decryptionKeys() {
      return ok([{ privateKey: ml_kem1024.keygen().secretKey }, { privateKey: keys.secretKey.slice() }])
    } }, directory: { verificationKeys: assert.fail } })
}

test('fixed signed inbox, portable message and signed and anonymous two-part streams', async () => {
  const mailbox = receiver()
  const item = value(await mailbox.open(data.signedInput))
  assert.equal(item.kind, 'verified')
  assert.equal(item.sender, data.sender)
  assert.equal(item.body, note.body)
  const portable = value(await mailbox.openFile(raw(data.portable)))
  assert.equal(portable.author.sender, data.sender)
  assert.deepEqual(value(await portable.attachments[0].read()), plainFixture)
  const signed = value(await mailbox.open(data.signedStream))
  assert.equal(signed.kind, 'verified')
  assert.equal(signed.sender, data.sender)
  for (const index of [1, 0]) {
    assert.deepEqual(value(await signed.attachments[0].decryptPart(index, raw(data.signedChunks[index]))),
      index ? plainFixture.slice(3) : plainFixture.slice(0, 3))
  }
  const dropped = value(await mailbox.open(data.input))
  assert.equal(dropped.kind, 'unsigned')
  const result = []
  for (const [i, chunk] of data.ciphertext.entries()) {
    result.push(...value(await dropped.attachments[0].decryptPart(i, raw(chunk))))
  }
  assert.deepEqual(Uint8Array.from(result), plainFixture)
})

const binding = JSON.parse(data.input.descriptors[0]).arr
const unavailable = { acceptsKeyHandle: true, transfer: assert.fail }

test('inbox and saved attachments require a version 2 binding with an inbox hash', async () => {
  const mailbox = receiver()
  for (const fields of [{ v: undefined }, { v: 1 }, { v: 3 }, { addr: undefined }, { addr: '' }]) {
    const info = { ...binding, ...fields }
    const input = { ...data.input, descriptors: [descriptor(info)] }
    assert.deepEqual(await mailbox.open(input), bad('attachment-error'))
    assert.deepEqual(await reopenAttachment(mailbox, info, unavailable), bad('attachment-error'))
  }
})

test('saved attachment selects a key by authenticating the sample before worker handoff', async () => {
  const mailbox = receiver()
  const sample = { index: 1, bytes: raw(data.ciphertext[1]) }
  assert.deepEqual(await reopenAttachment(mailbox, binding, unavailable), bad('key-unavailable'))
  const bridge = { acceptsKeyHandle: true, async transfer(info, usage, key) {
    assert.equal(usage, 'decrypt')
    assert.equal(key.extractable, false)
    assert.deepEqual(info, binding)
    const opened = value(await decryptAttachmentPart(key, info, sample.index, sample.bytes))
    assert.deepEqual(opened, plainFixture.slice(3))
    return ok()
  } }
  value(await reopenAttachment(mailbox, { ...binding, sample }, bridge))
  value(await reopenAttachment(mailbox, { ...binding, sealedHeader: data.input.sealedHeader }, bridge))
  sample.bytes[0] ^= 1
  assert.deepEqual(await reopenAttachment(mailbox, { ...binding, sample }, unavailable), bad('attachment-error'))
})
