import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createMailbox } from '@techsologic/secure-messaging'
import * as platform from '@techsologic/secure-messaging/platform'
import { encryptAttachmentPart, receiveAttachmentKey } from '@techsologic/data-crypto/attachments'
import { contentDigest } from '@techsologic/data-crypto/proofs'
import { decapsulate, decrypt, encapsulate } from '../dist/crypto.js'
import { frame, inboxFrame, openFrame } from '../dist/wire.js'
import { bad, bytes, delivered, descriptor, file, note, ok, options, pair, plainFixture, publish, stream, value } from './support.mjs'

const chunk = 10 * 1024 * 1024

test('signed video parts can be checked independently on a seek and a repeat read', async () => {
  const { sender, inbox, route, bob, alice } = await pair()
  const video = { name: 'video.mp4', type: 'video/mp4', size: 2 * chunk + 5 }
  const parts = [new Uint8Array(chunk).fill(1), new Uint8Array(chunk).fill(2), plainFixture]
  const { input, ciphertext } = await stream(sender.seal({ ...route, ...note, attachments: [video] }), [parts])
  const opened = value(await inbox.open(input))
  assert.equal(opened.kind, 'verified')
  const [attachment] = opened.attachments
  assert.equal(attachment.partSize, chunk)
  assert.equal(attachment.partCount, 3)
  const { header } = await openFrame(options(bob, alice), inboxFrame(input.sealedHeader), bob.hash,
    new AbortController().signal)
  assert.equal(header.attachments[0].partDigests.length, 3)
  for (const [i, part] of parts.entries()) {
    const digest = await contentDigest(part, 'base64url')
    assert.equal(header.attachments[0].partDigests[i], digest)
    assert(!input.descriptors[0].includes(digest))
  }
  for (const index of [2, 0, 2, 1]) {
    assert.deepEqual(value(await attachment.decryptPart(index, ciphertext[0][index])), parts[index])
  }
  assert.deepEqual(await attachment.decryptPart(3, ciphertext[0][2]), bad('attachment-error'))
})

test('a successful key transfer alone cannot complete a signed upload', async () => {
  const { sender, route } = await pair()
  const prepared = value(await sender.seal({ ...route, ...note, attachments: [file] }))
  let published = false
  const result = await prepared.deliver({
    async upload(writer) {
      const info = value(platform.archiveInfo(writer))
      value(await platform.attachWorker(writer, { acceptsKeyHandle: true, transfer: async () => ok() }))
      return ok(descriptor(info))
    },
    async publish() { published = true; return ok() }
  })
  assert.equal(published, false)
  assert.deepEqual(result, bad('attachment-error'))
})

for (const transport of ['handle', 'jwk']) {
  test('worker ' + transport + ' verifies signed parts during a seek and after reopening', async () => {
    const { alice, bob, route } = await pair()
    const sender = createMailbox(options(alice, bob, { workerKeyTransport: transport }))
    const inbox = createMailbox(options(bob, alice, { workerKeyTransport: transport }))
    const acceptsKeyHandle = transport === 'handle'
    const parts = [plainFixture.slice(0, 3), plainFixture.slice(3)]
    const encrypted = []
    let encryptionKey
    const publication = await publish(sender.seal({ ...route, ...note, attachments: [file] }), async writer => {
      const info = value(platform.archiveInfo(writer))
      value(await platform.attachWorker(writer, { acceptsKeyHandle, async transfer(binding, usage, key) {
        assert.deepEqual(binding, info)
        assert.equal(usage, 'encrypt')
        encryptionKey = await receiveAttachmentKey(key, usage, acceptsKeyHandle)
        return ok()
      } }))
      assert.deepEqual(await platform.recordWorkerPart(writer, 1, parts[0]), bad('attachment-error'))
      for (const [i, part] of parts.entries()) {
        value(await platform.recordWorkerPart(writer, i, part))
        encrypted.push(value(await encryptAttachmentPart(encryptionKey, info, i, part)))
      }
      assert.deepEqual(await platform.recordWorkerPart(writer, 2, parts[1]), bad('attachment-error'))
      return ok(descriptor(info))
    })
    const input = delivered(publication)
    const item = value(await inbox.open(input))
    const [attachment] = item.attachments
    const binding = JSON.parse(attachment.descriptor).arr
    const keyOnly = { acceptsKeyHandle, transfer: assert.fail }
    assert.deepEqual(await platform.attachWorker(attachment, keyOnly), bad('attachment-error'))
    const frame = inboxFrame(input.sealedHeader)
    let checks = 0
    const worker = { ...keyOnly, async transferVerified(info, material, proof) {
      assert.deepEqual(info, binding)
      assert.deepEqual(Object.keys(proof).sort(), ['partDigests', 'partSize', 'size'])
      const key = await receiveAttachmentKey(material, 'decrypt', acceptsKeyHandle)
      await assert.rejects(decrypt(key, frame.iv, frame.ciphertext))
      for (const i of [1, 0]) {
        const read = await platform.decryptVerifiedPart(key, info, structuredClone(proof), i, encrypted[i])
        assert.deepEqual(value(read), parts[i])
      }
      const different = { ...proof, partDigests: proof.partDigests.toReversed() }
      assert.deepEqual(await platform.decryptVerifiedPart(key, info, different, 0, encrypted[0]), bad('attachment-error'))
      checks++
      return ok()
    } }
    value(await platform.attachWorker(attachment, worker))
    const sample = { index: 1, bytes: encrypted[1] }
    assert.deepEqual(await platform.reopenAttachment(inbox, { ...binding, sample }, worker), bad('attachment-error'))
    value(await platform.reopenAttachment(inbox, { ...binding, sample, sealedHeader: input.sealedHeader }, worker))
    assert.equal(checks, 2)
  })
}

test('a part that differs from the signed source returns no bytes even with a valid encryption tag', async () => {
  const { sender, inbox, route } = await pair()
  let encrypted
  const publication = await publish(sender.seal({ ...route, ...note, attachments: [file] }), async writer => {
    const info = value(platform.archiveInfo(writer))
    let key
    value(await platform.attachWorker(writer, { acceptsKeyHandle: true, async transfer(_, usage, material) {
      key = material
      return ok()
    } }))
    value(await platform.recordWorkerPart(writer, 0, plainFixture))
    encrypted = value(await encryptAttachmentPart(key, info, 0, bytes(1, 2, 3, 4, 5)))
    return ok(descriptor(info))
  })
  const item = value(await inbox.open(delivered(publication)))
  assert.equal(item.kind, 'verified')
  assert.deepEqual(await item.attachments[0].decryptPart(0, encrypted), bad('attachment-error'))
})

test('header keys are non-exportable even with worker JSON transport', async () => {
  const { bob } = await pair()
  const keys = await encapsulate(bob.publicKey, true)
  const keyFor = await decapsulate(keys.composite, bob.decryptionKey, true)
  assert.equal(keys.headerKey.extractable, false)
  assert.equal(keys.attachmentKey.extractable, true)
  assert.equal((await keyFor('header')).extractable, false)
  assert.equal((await keyFor('portable')).extractable, false)
})

test('preflight and signature use separate disposable copies and publication retries use neither', async () => {
  const { alice, bob, route } = await pair()
  const config = options(alice, bob)
  const lookup = config.keys.signingKeys
  const copies = []
  config.keys.signingKeys = async source => {
    const local = value(await lookup(source))
    copies.push(local.signingKey)
    return ok(local)
  }
  const mail = createMailbox(config)
  const prepared = value(await mail.seal({ ...route, ...note, attachments: [file] }))
  let attempts = 0
  const adapter = {
    async upload(writer) {
      assert.equal(copies.length, 1)
      assert(copies[0].every(b => b === 0))
      value(await writer.encryptNext(plainFixture))
      return ok(descriptor(value(platform.archiveInfo(writer))))
    },
    async publish() {
      attempts++
      assert.equal(copies.length, 2)
      assert(copies[1].every(b => b === 0))
      return attempts === 1 ? bad('unavailable') : ok()
    }
  }
  assert.deepEqual(await prepared.deliver(adapter), bad('unavailable'))
  value(await prepared.deliver(adapter))
  assert.equal(attempts, 2)
  assert.equal(copies.length, 2)
})

test('signing access is checked before and after upload, including cancellation during signing', async () => {
  const { alice, bob, route } = await pair()
  const draft = { ...route, ...note, attachments: [file] }
  const mismatch = createMailbox(options({ ...alice, signingKey: bob.signingKey }, bob))
  assert.deepEqual(await mismatch.seal(draft), bad('key-mismatch'))
  for (const reason of ['cancelled', 'key-unavailable']) {
    const config = options(alice, bob)
    const lookup = config.keys.signingKeys
    const prepared = value(await createMailbox(config).seal(draft))
    const stop = new AbortController()
    let finalKey
    config.keys.signingKeys = async source => {
      if (reason === 'key-unavailable') throw new Error('locked')
      const local = value(await lookup(source))
      finalKey = local.signingKey
      stop.abort()
      return ok(local)
    }
    let published = false
    const result = await prepared.deliver({
      async upload(writer) {
        value(await writer.encryptNext(plainFixture))
        return ok(descriptor(value(platform.archiveInfo(writer))))
      },
      async publish() { published = true; return ok() }
    }, stop.signal)
    assert.deepEqual(result, bad(reason))
    assert.equal(published, false)
    if (reason === 'cancelled') assert(finalKey.every(b => b === 0))
  }
})

test('a 512-part manifest fits the signed header and the aggregate metadata limit still applies', async () => {
  const { alice, bob, sender, inbox, route } = await pair()
  const video = { name: 'test.mp4', type: 'video/mp4', size: 512 * chunk }
  value(await sender.seal({ ...route, ...note, attachments: [video] })).close()
  assert.deepEqual(await sender.seal({ ...route, ...note, attachments: [video, video, video] }), bad('limit-exceeded'))
  // Exercise the same count with small parts in the routine suite.
  const parts = Array.from({ length: 512 }, (_, i) => bytes(i >> 8, i & 255))
  const { input, ciphertext } = await stream(sender.seal({ ...route, ...note,
    attachments: [{ ...video, size: 1024 }] }), [parts])
  const opened = value(await inbox.open(input))
  assert.equal(opened.attachments[0].partCount, 512)
  assert.deepEqual(value(await opened.attachments[0].decryptPart(511, ciphertext[0][511])), parts[511])
  const { header } = await openFrame(options(bob, alice), inboxFrame(input.sealedHeader), bob.hash,
    new AbortController().signal)
  const { headerKey, composite } = await encapsulate(bob.publicKey, false)
  const original = header.attachments[0]
  for (const override of [{ partSize: 0 }, { partSize: chunk + 1 }, { partDigests: undefined },
    { partDigests: original.partDigests.slice(1) }, { partDigests: Array(512).fill('wrong') }]) {
    const candidate = { ...header, attachments: [{ ...original, ...override }] }
    await assert.rejects(frame(candidate, headerKey, composite), error => error.reason === 'attachment-error')
  }
})
