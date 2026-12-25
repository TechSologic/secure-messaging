import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createMailbox } from '@techsologic/secure-messaging'
import { archiveInfo, attachWorker, reopenAttachment } from '@techsologic/secure-messaging/platform'
import { bad, delivered, descriptor, file, note, ok, options, pair, plainFixture, publish, stream, value } from './support.mjs'

test('cancellation before upload is distinct from loss of the publish acknowledgement', async () => {
  const { sender, route } = await pair()
  const message = value(await sender.seal({ ...route, ...note }))
  const stop = new AbortController()
  let calls = 0
  const delivery = {
    async publish() {
      calls++
      stop.abort()
      throw new Error('connection interrupted')
    }
  }
  assert.deepEqual(await message.deliver(delivery, AbortSignal.abort()), bad('cancelled'))
  assert.equal(calls, 0)
  assert.deepEqual(await message.deliver(delivery, stop.signal), bad('outcome-unknown'))
  assert.equal(calls, 1)
})

test('stopping during an upload drops the writer and prevents publication', async () => {
  const { sender, route } = await pair()
  const message = value(await sender.seal({ ...route, ...note, attachments: [file] }))
  let writer, publications = 0
  const delivery = {
    async upload(f) {
      writer = f
      const info = value(archiveInfo(f))
      value(await f.encryptNext(plainFixture))
      sender.close()
      return ok(descriptor(info))
    },
    async publish() { publications++; return ok() }
  }
  assert.deepEqual(await message.deliver(delivery), bad('closed'))
  assert.equal(archiveInfo(writer).ok, false)
  assert.equal((await writer.encryptNext(plainFixture)).ok, false)
  assert.equal(publications, 0)
})

test('a reader can hand an attachment to a restarted worker without reopening the message', async () => {
  const { sender, inbox, route } = await pair()
  const { input } = await stream(sender.seal({ ...note, ...route, attachments: [file] }), [[plainFixture]])
  const attachment = value(await inbox.open(input)).attachments[0]
  const received = []
  const worker = { acceptsKeyHandle: true, transfer: assert.fail, async transferVerified(info, key, parts) {
    received.push({ info, key, parts })
    if (received.length === 1) return bad('unavailable')
    return ok()
  } }
  assert.deepEqual(await attachWorker(attachment, worker), bad('unavailable'))
  value(await attachWorker(attachment, worker))
  value(await attachWorker(attachment, worker))
  assert.equal(received.length, 3)
  for (const transfer of received) {
    assert.equal(transfer.parts.size, file.size)
    assert.equal(transfer.parts.partDigests.length, 1)
    assert(Object.isFrozen(transfer.parts.partDigests))
    assert.equal(transfer.key.extractable, false)
    assert.deepEqual(transfer.key.usages, ['decrypt'])
    assert.deepEqual(transfer.info, JSON.parse(input.descriptors[0]).arr)
  }
  inbox.close()
  assert.deepEqual(await attachWorker(attachment, worker), bad('closed'))
  assert.equal(received.length, 3)
})

test('synchronous and asynchronous lookup failures leave verified commands pending', async () => {
  const { alice, bob, route, sender } = await pair()
  const command = { id: 1, type: 'NOTICE', response: false, data: {} }
  const input = delivered(await publish(sender.sealCommand({
    from: { address: alice.address, kind: 'identity' }, to: route.to, command
  })))
  for (const lookup of [() => { throw new Error('directory unavailable') }, async () => { throw new Error('offline') }]) {
    const inbox = createMailbox(options(bob, alice, { directory: { verificationKeys: lookup } }))
    assert.deepEqual(await inbox.open(input), bad('verification-unavailable'))
  }
})

test('a stored archive and inbox use the same candidate selection and clear all key copies', async () => {
  const { alice, bob, route, sender } = await pair()
  const { input, ciphertext } = await stream(sender.seal({ ...route, ...note, attachments: [file] }), [[plainFixture]])
  const issued = []
  const mailbox = createMailbox(options(bob, alice, { keys: { async decryptionKeys() {
    const candidates = [new Uint8Array(3).fill(1), alice.decryptionKey.slice(),
      bob.decryptionKey.slice(), alice.decryptionKey.slice()]
    issued.push(...candidates)
    return ok(candidates.map(privateKey => ({ privateKey })))
  } } }))
  const item = value(await mailbox.open(input))
  assert.equal(item.body, note.body)
  assert(issued.every(key => key.every(byte => byte === 0)))
  const sample = { index: 0, bytes: ciphertext[0][0] }
  const binding = { ...JSON.parse(input.descriptors[0]).arr, sealedHeader: input.sealedHeader, sample }
  let calls = 0
  value(await reopenAttachment(mailbox, binding, {
    acceptsKeyHandle: true, transfer: assert.fail, async transferVerified() { calls++; return ok() }
  }))
  assert.equal(calls, 1)
  assert.equal(issued.length, 8)
  assert(issued.every(key => key.every(byte => byte === 0)))
})

test('a publication in flight cannot be submitted twice or silently retried after success', async () => {
  const { sender, route } = await pair()
  const message = value(await sender.seal({ ...route, ...note }))
  const started = Promise.withResolvers()
  const finish = Promise.withResolvers()
  let calls = 0
  const delivery = {
    async publish() {
      calls++
      started.resolve()
      return finish.promise
    }
  }
  const pending = message.deliver(delivery)
  await started.promise
  assert.deepEqual(await message.deliver(delivery), bad('unavailable'))
  finish.resolve(ok(42))
  assert.deepEqual(await pending, ok(42))
  assert.deepEqual(await message.deliver(delivery), bad('unavailable'))
  assert.equal(calls, 1)
})

test('key storage exceptions remain distinct from message and attachment errors', async () => {
  const { alice, bob, sender, route } = await pair()
  const input = delivered(await publish(sender.seal({ ...route, ...note })))
  const keys = {
    signingKeys() { throw new Error('locked') },
    async decryptionKeys() { throw new Error('locked') }
  }
  const inbox = createMailbox(options(bob, alice, { keys }))
  const outgoing = createMailbox(options(alice, bob, { keys }))
  assert.deepEqual(await inbox.open(input), bad('key-unavailable'))
  assert.deepEqual(await outgoing.seal({ ...route, ...note }), bad('key-unavailable'))
})

test('a worker handoff consumes a writer even if the upload callback cannot confirm completion', async () => {
  const { sender, route } = await pair()
  const message = value(await sender.seal({ ...route, ...note, attachments: [file] }))
  let calls = 0, published = false
  const worker = { acceptsKeyHandle: true, async transfer() { calls++; return bad('unavailable') } }
  const attempts = []
  const result = await message.deliver({
    async upload(writer) {
      const info = value(archiveInfo(writer))
      attempts.push(await attachWorker(writer, worker))
      attempts.push(await attachWorker(writer, worker))
      attempts.push(await writer.encryptNext(plainFixture))
      return ok(descriptor(info))
    },
    async publish() { published = true; return ok() }
  })
  assert.equal(calls, 1)
  assert.equal(published, false)
  assert.deepEqual(attempts, [bad('unavailable'), bad('attachment-error'), bad('attachment-error')])
  assert.deepEqual(result, bad('attachment-error'))
})
