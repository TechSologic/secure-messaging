import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createMailbox, sealAnonymous } from '@techsologic/secure-messaging'
import { archiveInfo, attachWorker, combineFile, detachFile, multipartInfo, readGrant, wrapGrant }
  from '@techsologic/secure-messaging/platform'
import { createReporter, reportDestination } from '@techsologic/secure-messaging/reports'
import { encapsulate, encrypt } from '../dist/crypto.js'
import { decode } from '../dist/internal.js'
import { frame, openFrame, parseFrame } from '../dist/wire.js'
import { bad, bytes, delivered, descriptor, file, note, ok, options, pair,
  plainFixture, publish, stream, value } from './support.mjs'

test('a publish retry preserves exact descriptors and ciphertext, with no second upload', async () => {
  const { sender, route } = await pair()
  const prepared = value(await sender.seal({ ...route, ...note, attachments: [file] }))
  let previous, writer, uploads = 0, sends = 0
  const delivery = {
    async upload(f) {
      uploads++
      writer = f
      const info = value(archiveInfo(f))
      const pending = f.encryptNext(plainFixture)
      assert.deepEqual(await f.encryptNext(plainFixture), bad('attachment-error'))
      assert.equal(value(await pending).length, file.size + 16)
      assert.deepEqual(await f.encryptNext(plainFixture), bad('attachment-error'))
      assert.deepEqual(await attachWorker(f, { transfer: assert.fail }), bad('attachment-error'))
      return ok(descriptor(info))
    },
    async publish(message) {
      sends++
      if (!previous) {
        previous = JSON.stringify(message)
        assert.throws(() => { message.descriptors[0] = '' })
        assert.throws(() => { message.destination.addressHash = 'changed' })
        return bad('unavailable')
      }
      assert.equal(JSON.stringify(message), previous)
      return ok(7)
    }
  }
  assert.deepEqual(await prepared.deliver(delivery), bad('unavailable'))
  assert.deepEqual(await prepared.deliver({ ...delivery }), bad('route-changed'))
  assert.equal(value(await prepared.deliver(delivery)), 7)
  assert.equal(uploads, 1)
  assert.equal(sends, 2)
  assert.equal((await prepared.deliver(delivery)).ok, false)
  assert.equal((await writer.encryptNext(plainFixture)).ok, false)
  assert.equal(multipartInfo(writer).ok, false)
})

test('partial writes and mismatched descriptors never publish', async () => {
  const { route } = await pair()
  for (const mode of ['missing', 'partial', 'key', 'iv', 'addr', 'v', 'cancelled']) {
    const msg = value(await sealAnonymous({ ...note, to: route.to, attachments: [file] }))
    const delivery = {
      async upload(writer) {
        const info = value(archiveInfo(writer))
        if (mode === 'partial') value(await writer.encryptNext(bytes(1)))
        else if (mode === 'cancelled') return bad('cancelled')
        else {
          value(await writer.encryptNext(plainFixture))
          info[mode] = 'changed'
        }
        return ok(descriptor(info))
      },
      publish: assert.fail
    }
    if (mode === 'missing') delete delivery.upload
    assert.equal((await msg.deliver(delivery)).ok, false)
    assert.equal((await msg.deliver(delivery)).ok, false)
  }
})

test('attachment metadata, grant encapsulation, empty part and cancellation', async () => {
  const { inbox, route, sender } = await pair()
  const grant = { confidential: 'grant-only-marker-70' }
  const access = value(wrapGrant(grant))
  const attachments = [{ ...file, access }, { name: 'empty', size: 0, type: '' }]
  const { input, ciphertext } = await stream(sender.seal({ ...route, ...note, attachments }), [[plainFixture], [bytes()]])
  assert(!JSON.stringify(input.descriptors).includes(grant.confidential))
  assert.deepEqual(await inbox.open({ ...input, descriptors: input.descriptors.toReversed() }), bad('attachment-error'))
  const opened = value(await inbox.open(input))
  assert.deepEqual(value(readGrant(opened.attachments[0])), grant)
  assert.deepEqual(value(await opened.attachments[1].decryptPart(0, ciphertext[1][0])), bytes())
  assert.deepEqual(await opened.attachments[0].decryptPart(1, ciphertext[0][0]), bad('attachment-error'))
  inbox.close()
  assert.deepEqual(await opened.attachments[0].decryptPart(0, ciphertext[0][0]), bad('closed'))
  assert.deepEqual(readGrant(opened.attachments[0]), bad('closed'))
  assert.deepEqual(await sealAnonymous({ ...note, to: route.to, attachments }), bad('invalid-message'))
})

test('portable attachment tags and lengths are checked, including nonzero view offsets', async () => {
  const { inbox, route, sender } = await pair()
  const packet = value(await sender.sealFile({ ...route, ...note, attachments: [{ ...file, bytes: plainFixture }] }))
  const split = value(detachFile(packet, [file.size]))
  assert.deepEqual(value(combineFile(split.header, split.attachments)), packet)
  assert.equal(detachFile(packet, [file.size - 1]).ok, false)
  assert.deepEqual(detachFile(packet, Array(513).fill(0)), bad('limit-exceeded'))
  assert.deepEqual(combineFile(split.header, Array(513).fill(split.attachments[0])), bad('limit-exceeded'))
  const view = new Uint8Array(packet.length + 7)
  view.set(packet, 5)
  const message = value(await inbox.openFile(view.subarray(5, 5 + packet.length)))
  assert.deepEqual(value(await message.attachments[0].read()), plainFixture)
  packet[4] ^= 1
  const changed = value(await inbox.openFile(packet))
  assert.deepEqual(await changed.attachments[0].read(), bad('attachment-error'))
  packet[0] ^= 1
  assert.deepEqual(await inbox.openFile(packet), bad('invalid-message'))
})

test('portable files reject recipient replacement of signed attachment bytes', async () => {
  const { alice, bob, inbox, route, sender } = await pair()
  const other = await pair()
  const packet = value(await sender.sealFile({ ...route, ...note,
    attachments: [{ ...file, bytes: plainFixture }] }))
  const { header } = await openFrame(options(bob, alice), parseFrame(packet, true), undefined,
    new AbortController().signal)
  const replacement = bytes(9, 8, 7, 6, 5)
  const iv = decode(header.attachments[0].iv)
  const sameRecipient = await encapsulate(bob.publicKey, false, 'portable')
  const forged = await frame(header, sameRecipient.headerKey, sameRecipient.composite,
    [await encrypt(sameRecipient.attachmentKey, iv, replacement)])
  const opened = value(await inbox.openFile(forged))
  assert.equal(opened.author.kind, 'verified')
  assert.deepEqual(await opened.attachments[0].read(), bad('attachment-error'))
  const differentRecipient = await encapsulate(other.bob.publicKey, false, 'portable')
  const relayed = await frame(header, differentRecipient.headerKey, differentRecipient.composite,
    [await encrypt(differentRecipient.attachmentKey, iv, replacement)])
  assert.deepEqual(await other.inbox.openFile(relayed), bad('invalid-message'))
  assert.deepEqual(value(await value(await inbox.openFile(packet)).attachments[0].read()), plainFixture)
  const keyOnly = createMailbox(options(bob, alice, { keys: {
    decryptionKeys: async () => ok([{ privateKey: bob.decryptionKey.slice() }])
  } }))
  assert.deepEqual(value(await value(await keyOnly.openFile(packet)).attachments[0].read()), plainFixture)
})

test('reports bind both destination keys and yield only a signing fingerprint', async () => {
  const { alice, bob, inbox } = await pair()
  const reporter = createReporter({ loadSeed: async () => ok(new Uint8Array(32).fill(2)) }, new AbortController().signal)
  const to = value(await reportDestination(bob.address))
  const report = { ...note, timestamp: Date.now() }
  const keys = { publicKey: bob.publicKey, validationKeys: [bob.validationKey] }
  const pub = await publish(reporter.seal(to, keys, report))
  const item = value(await inbox.open(delivered(pub)))
  assert.equal(item.kind, 'unsigned')
  assert.equal(item.reportFingerprint, value(await reporter.fingerprint()))
  assert.deepEqual(await reporter.seal(to, { ...keys, publicKey: alice.publicKey }, report), bad('key-mismatch'))
  assert.deepEqual(await reporter.seal(to, { ...keys, validationKeys: [alice.validationKey] }, report), bad('key-mismatch'))
})

test('wrong local key ownership cannot confer a reply route', async () => {
  const { alice, bob, sender, route } = await pair()
  const inbox = createMailbox(options(bob, alice, { keys: {
    decryptionKeys: async () => ok([{ privateKey: bob.decryptionKey.slice(),
      owner: { address: bob.address, publicKey: alice.publicKey } }])
  } }))
  const item = value(await inbox.open(delivered(await publish(sender.seal({ ...route, ...note })))))
  assert.deepEqual(await inbox.reply(item, note), bad('route-changed'))
})
