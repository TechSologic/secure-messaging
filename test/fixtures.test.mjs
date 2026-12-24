import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { createMailbox } from '@techsologic/secure-messaging'
import { reopenAttachment } from '@techsologic/secure-messaging/platform'
import { decryptAttachmentPart } from '@techsologic/data-crypto/attachments'
import { bad, note, ok, plainFixture, raw, value } from './support.mjs'

function fixture(name) {
  return JSON.parse(readFileSync(new URL('./fixtures/' + name + '.json', import.meta.url), 'utf8'))
}
const keys = ml_kem1024.keygen(new Uint8Array(64).fill(7))
function receiver(attachmentReads = 'counter', multiple = false) {
  return createMailbox({ closed: new AbortController().signal, attachmentReads,
    keys: { async decryptionKeys() {
      const matching = { privateKey: keys.secretKey.slice() }
      return ok(multiple ? [{ privateKey: ml_kem1024.keygen().secretKey }, matching] : [matching])
    } }, directory: { verificationKeys: assert.fail } })
}

test('fixed signed inbox, portable message and two-part anonymous upload', async () => {
  const data = fixture('messages')
  const mailbox = receiver('counter', true)
  const item = value(await mailbox.open(data.signedInput))
  assert.equal(item.kind, 'verified')
  assert.equal(item.sender, data.sender)
  assert.equal(item.body, note.body)
  const portable = value(await mailbox.openFile(raw(data.portable)))
  assert.equal(portable.author.sender, data.sender)
  assert.deepEqual(value(await portable.attachments[0].read()), plainFixture)
  const dropped = value(await mailbox.open(data.input))
  assert.equal(dropped.kind, 'unsigned')
  const result = []
  for (const [i, chunk] of data.ciphertext.entries()) {
    result.push(...value(await dropped.attachments[0].decryptPart(i, raw(chunk))))
  }
  assert.deepEqual(Uint8Array.from(result), plainFixture)
})

test('stored untyped record and unversioned archive, including v1 and v2 single-IV read policies', async () => {
  const { input, ciphertext } = fixture('single')
  const single = receiver('allow-single-iv')
  const strict = receiver()
  const data = raw(ciphertext)
  for (const version of [undefined, 1, 2]) {
    const metadata = JSON.parse(input.descriptors[0])
    metadata.arr.v = version
    if (version === 2) metadata.arr.addr = input.recipientHash
    const message = { ...input, descriptors: [JSON.stringify(metadata)] }
    const opened = value(await single.open(message))
    assert.equal(opened.content.kind, 'message')
    assert.equal(opened.body, note.body)
    assert.deepEqual(value(await opened.attachments[0].decryptPart(0, data)), plainFixture)
    const result = await strict.open(message)
    if (version === 2) assert.deepEqual(await value(result).attachments[0].decryptPart(0, data), bad('attachment-error'))
    else assert.deepEqual(result, bad('attachment-error'))
  }
})

test('saved attachment selects a key by authenticating the sample before worker handoff', async () => {
  const { input, ciphertext } = fixture('single')
  const mailbox = receiver('allow-single-iv', true)
  const binding = JSON.parse(input.descriptors[0]).arr
  const sample = { index: 0, bytes: raw(ciphertext) }
  const unavailable = { acceptsKeyHandle: true, transfer: assert.fail }
  assert.deepEqual(await reopenAttachment(mailbox, binding, unavailable), bad('key-unavailable'))
  const bridge = { acceptsKeyHandle: true, async transfer(info, usage, key) {
    assert.equal(usage, 'decrypt')
    assert.equal(key.extractable, false)
    assert.deepEqual(value(await decryptAttachmentPart(key, info, 0, sample.bytes, 'allow-single-iv')), plainFixture)
    return ok()
  } }
  value(await reopenAttachment(mailbox, { ...binding, sample }, bridge))
  sample.bytes[0] ^= 1
  assert.deepEqual(await reopenAttachment(mailbox, { ...binding, sample }, unavailable), bad('attachment-error'))
})
