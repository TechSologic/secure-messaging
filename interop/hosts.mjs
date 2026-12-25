import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createMailbox, sealAnonymous, bindRecipient } from '@techsologic/secure-messaging'
import { addressHash, archiveInfo, attachWorker, openGreeting, sealGreeting, wrapGrant, readGrant,
  recordWorkerPart, reopenAttachment, detachFile, combineFile, multipartInfo } from '@techsologic/secure-messaging/platform'
import { createReporter, reportDestination } from '@techsologic/secure-messaging/reports'
import { pair, options, bad, ok, delivered, publish, stream, b64, raw, file, note, bytes, value, descriptor } from '../test/support.mjs'
import { encrypt, encapsulate } from '../dist/crypto.js'
import { concat, random, utf8 } from '../dist/internal.js'
import { inboxFrame, openFrame } from '../dist/wire.js'
import { dropUpload, safeHost } from './fixtures.mjs'

globalThis.window = globalThis.self = globalThis
globalThis.location = new URL('https://local.invalid/')
const { SOURCE, DEPLOYMENT } = process.env
const load = path => import(pathToFileURL(resolve(SOURCE, path)).href)
const app = createRequire(resolve(SOURCE, 'client/package.json'))
await import(app.resolve('@angular/compiler'))
const client = 'client/src/app'
const { SafeMessagingService: Safe } = await load(client + '/services/safe-messaging.service.ts')
const { DropMessagingService: Drop } = await load('client/eyesonly/src/app/services/drop-messaging.service.ts')
const { reopenWorkerAttachment } = await load(client + '/services/message-worker-bridge.ts')
// Resolve opaque handles through the same package instance as each TypeScript service.
const appPackage = app('@techsologic/secure-messaging')
const appPlatform = app('@techsologic/secure-messaging/platform')
const dropPackage = createRequire(resolve(SOURCE, 'client/eyesonly/package.json'))('@techsologic/secure-messaging')
const { EyesFile } = await load(client + '/lib/eyesFile.ts')
const { C2Service } = await load(client + '/services/c2.service.ts')
const { SafeCrypto: Worker } = await load('serviceWorker/src/lib/safeCrypto.ts')
const address = await load(client + '/lib/receiveAddressFormat.ts')
const greetings = await load(client + '/lib/dropGreeting.ts')
const { receiveAttachmentKey } = await import(app.resolve('@techsologic/data-crypto/attachments'))

const host = (name, fn) => test(DEPLOYMENT + ' | ' + name, fn)
const parts = [bytes(0, 255, 9), bytes(8, 7)]
const plain = bytes(...parts.flatMap(p => [...p]))
const local = new File([plain], file.name, { type: file.type })
const access = { version: 2, signatureAlgorithm: 'Ed25519', signingKeyId: 'synthetic',
  writerAccessId: 'test', spaceAuthorityId: 'test', spaceKeyEpochHash: 'test',
  publicKey: 'synthetic-public', privateKeyPkcs8: 'synthetic-only' }
const base = () => ({ subject: note.subject, message: note.body, msgType: 'RECORD', timestamp: Date.now(), attachments: [] })
function safeFor(t, owner, peer) {
  const host = safeHost(Safe, owner, peer, b64)
  t.after(() => host.messaging.ngOnDestroy())
  return host
}

host('address generation and readable greetings in both directions', async () => {
  const { alice } = await pair()
  assert.equal(await address.receiveAddressHash(alice.address), alice.hash)
  assert(await address.verifyReceiveAddressPublicKey(alice.address, b64(alice.publicKey)))
  assert(await address.verifyReceiveAddressValidationKey(alice.address, b64(alice.validationKey)))
  const identity = value(await appPlatform.generateIdentity())
  const keys = { publicKey: b64(identity.publicKey), validationKey: b64(identity.validationKey) }
  const recipient = await address.createReceiveAddressV3(keys.publicKey, keys.validationKey)
  assert.equal(value(await bindRecipient(recipient.address, raw(keys.publicKey))).addressHash, recipient.addressHash)
  assert.equal(value(await addressHash(recipient.address)), recipient.addressHash)
  const greeting = value(await sealGreeting(alice.address, note.subject))
  assert.equal(await greetings.readDropGreeting(alice.address, greeting), note.subject)
  assert.equal(value(await openGreeting(alice.address, await greetings.encryptDropGreeting(alice.address, note.subject))), note.subject)
})

host('Safe signs a streamed message, worker encrypts, package verifies and reads parts', async t => {
  const { alice, bob, inbox } = await pair()
  const { messaging } = safeFor(t, alice, bob)
  const source = EyesFile.fromFile(local)
  source.setManagedArchiveAccessMaterial(access)
  const send = await messaging.prepare(bob, { ...base(), sender: alice.address }, [source])
  const encrypted = []
  const pub = await publish(ok(send.prepared), async writer => {
    const info = value(appPlatform.archiveInfo(writer))
    let key
    value(await appPlatform.attachWorker(writer, {
      acceptsKeyHandle: send.acceptsKeyHandle,
      async transfer(binding, usage, material) {
        assert.equal(usage, 'encrypt')
        assert.deepEqual(binding, info)
        key = await receiveAttachmentKey(material, usage, send.acceptsKeyHandle)
        return ok()
      }
    }))
    const worker = new Worker({ getEyesEncryptionCryptoKey: async id => {
      assert.equal(id, info.key)
      return key
    }, getEyesDecryptionCryptoKey: assert.fail })
    t.after(() => worker.wipe())
    for (const [index, part] of parts.entries()) {
      value(await appPlatform.recordWorkerPart(writer, index, part))
      encrypted.push(await worker.encryptBinaryWithKEK(part, JSON.parse(descriptor(info)), index))
    }
    return ok(descriptor(info))
  })
  const item = value(await inbox.open(delivered(pub)))
  assert.equal(item.kind, 'verified')
  assert.equal(item.sender, alice.address)
  assert.equal(item.body, note.body)
  assert.deepEqual(value(readGrant(item.attachments[0])), access)
  for (const [i, part] of parts.entries()) {
    assert.deepEqual(value(await item.attachments[0].decryptPart(i, encrypted[i])), part)
  }
})

host('Drop streams anonymous multipart and empty files to package', async () => {
  const { bob, inbox } = await pair()
  const recipient = value(await dropPackage.bindRecipient(bob.address, bob.publicKey))
  const first = new Uint8Array(10 * 1024 * 1024).fill(57)
  const files = [new File([first, plain], file.name), new File([], 'empty.txt')]
  const { publication, uploaded } = await dropUpload(Drop, { address: bob.address, recipient }, note, files)
  const opened = value(await inbox.open(publication))
  assert.equal(opened.kind, 'unsigned')
  assert.equal(opened.body, note.body)
  assert.equal(uploaded.length, 3)
  let index = 0
  for (const [n, chunks] of [[first, plain], [bytes()]].entries()) {
    for (const [i, part] of chunks.entries()) {
      assert.deepEqual(value(await opened.attachments[n].decryptPart(i, uploaded[index++])), part)
    }
  }
})

for (const mode of ['signed', 'anonymous']) {
  host('package ' + mode + ' to Safe and worker with byte-for-byte part comparison', async t => {
    const { alice, bob, sender, route } = await pair()
    const { messaging } = safeFor(t, bob, alice)
    const attachments = [{ ...file }, { name: 'empty.txt', type: '', size: 0 }]
    if (mode === 'signed') attachments[0].access = value(wrapGrant(access))
    const draft = { ...note, attachments }
    const { input, ciphertext } = await stream(mode === 'signed' ? sender.seal({ ...route, ...draft })
      : sealAnonymous({ ...draft, to: route.to }), [parts, [bytes()]])
    const header = value(await messaging.open(input))
    assert.equal(header.message, note.body)
    assert.equal(header.attachments[1].type, 'text/plain')
    assert.equal(header.attachments[0].encryptedLen, file.size)
    assert.equal(messaging.status(header), mode === 'signed' ? 'VERIFIED' : 'UNSIGNED')
    assert.equal(messaging.status({ ...header }), 'UNSIGNED')
    if (mode === 'signed') {
      assert.deepEqual(header.attachments[0].managedArchiveAccess, access)
      assert.equal(header.sender, alice.address)
      const reply = await messaging.prepare(alice, { ...base(), sender: bob.address }, [], header)
      const sent = await publish(ok(reply.prepared))
      assert.equal(value(await sender.open(delivered(sent))).sender, bob.address)
    } else {
      assert.equal(header.sender, undefined)
    }
    for (const [n, chunks] of [parts, [bytes()]].entries()) {
      const archive = JSON.parse(input.descriptors[n])
      const material = await reopenWorkerAttachment({ ...archive.arr, sealedHeader: input.sealedHeader },
        bob.decryptionKey.slice(), true, new AbortController().signal)
      const worker = new Worker({ getEyesEncryptionCryptoKey: assert.fail,
        getEyesDecryptionCryptoKey: async (key, addr, part) => {
          assert.equal(addr, bob.hash)
          assert.equal(key, archive.arr.key)
          assert.equal(part.iv, archive.arr.iv)
          return mode === 'signed' ? { key: material.material, parts: material.parts } : material
        } })
      t.after(() => worker.wipe())
      for (const [i, part] of chunks.entries()) {
        assert.deepEqual(await worker.decryptBinaryWithKEK(ciphertext[n][i], archive, i), part)
      }
    }
  })
}

host('Safe portable files, signed checklists and detached whole ciphertexts', async t => {
  const { alice, bob, route, sender, inbox } = await pair()
  const { messaging } = safeFor(t, alice, bob)
  const checklist = JSON.stringify([{ id: 1, done: true, data: '🔐' }])
  const meta = { ...base(), msgType: 'CHECKBOX', message: checklist, sender: alice.address }
  const files = [local, new File([], 'empty.txt')].map(f => EyesFile.fromFile(f))
  const fromHost = new Uint8Array(await messaging.sealFile(bob, meta, files))
  const packet = value(await sender.sealFile({ ...route, subject: note.subject, body: checklist, kind: 'checklist',
    attachments: [{ ...file, bytes: plain }, { name: 'empty.txt', type: '', size: 0, bytes: bytes() }] }))
  const other = appPackage.createMailbox(options(bob, alice))
  t.after(() => other.close())
  for (const [reader, data] of [[inbox, fromHost], [other, packet]]) {
    const split = value(detachFile(data, [file.size, 0]))
    const combined = value(combineFile(split.header, split.attachments))
    assert.deepEqual(combined, data)
    const item = value(await reader.openFile(combined))
    assert.equal(item.kind, 'checklist')
    assert.equal(item.author.sender, alice.address)
    assert.equal(item.body, checklist)
    assert.deepEqual(value(await item.attachments[0].read()), plain)
    assert.deepEqual(value(await item.attachments[1].read()), bytes())
  }
})

// Reader fixtures must represent fields that the public writer rejects.
async function readerFixture(bob, header) {
  const { headerKey, composite } = await encapsulate(bob.publicKey, false)
  const iv = random(12)
  const ciphertext = await encrypt(headerKey, iv, utf8(JSON.stringify(header)))
  const length = new Uint8Array(4)
  new DataView(length.buffer).setUint32(0, ciphertext.length, true)
  return concat(bytes(12), iv, length, ciphertext, composite)
}

host('key lookup, invalid binding, unavailable verification and unsigned command handling', async t => {
  const { alice, bob, inbox, sender, route } = await pair()
  const { api, messaging } = safeFor(t, bob, alice)
  const command = { id: 1, type: 'ACTION', response: false, data: {} }
  const lookup = delivered(await publish(sender.sealCommand({ from: { kind: 'identity', address: alice.address },
    to: route.to, command })))
  assert(messaging.isCommand(value(await messaging.open(lookup))))
  api.getEyesValidationKeys = async () => []
  assert.deepEqual(await messaging.open(lookup), bad('verification-unavailable'))
  const pub = delivered(await publish(sender.seal({ ...route, ...note })))
  const { header } = await openFrame(options(bob, alice), inboxFrame(pub.sealedHeader), bob.hash, new AbortController().signal)
  const send = async extra => ({ ...pub, sealedHeader: b64(await readerFixture(bob, { ...header, ...extra })) })
  const offline = createMailbox(options(bob, alice, { directory: { verificationKeys: async () => bad('unavailable') } }))
  t.after(() => offline.close())
  assert.equal(value(await offline.open(await send({ senderValidationKey: undefined }))).kind, 'verification-unavailable')
  for (const extra of [{ senderValidationKey: b64(bob.validationKey) }, { message: 'changed' }]) {
    const invalid = await send(extra)
    assert.deepEqual(await inbox.open(invalid), bad('invalid-signature'))
    assert.deepEqual(await messaging.open(invalid), bad('invalid-signature'))
  }
  const unsigned = await readerFixture(bob, { ...base(), msgType: 'C2', cmd: JSON.stringify(command) })
  assert.deepEqual(await inbox.open({ ...pub, sealedHeader: b64(unsigned) }), bad('unverified-command'))
})

host('real command sender and verifier for contact, identity and invitation paths', async t => {
  const { alice, bob, inbox, sender, route } = await pair()
  const contact = { Id: bob.address, inboundAddress: alice.address }
  const { api, addresses, messaging } = safeFor(t, alice, bob)
  const receiver = safeFor(t, bob, alice).messaging
  let publication
  api.publishMessage = async (recipientHash, _id, sealedHeader, isCommand, _proof, descriptors) => {
    assert(isCommand)
    publication = { recipientHash, sealedHeader, descriptors }
  }
  const commands = Object.assign(Object.create(C2Service.prototype), {
    apiSvc: api, eyesAddrSvc: addresses, messaging, sessionGeneration: 1
  })
  for (const [mode, type] of [['contact', 'ADDR_REMOVE'], ['safe-identity-bootstrap', 'SPACE_SHARE_INVITE'],
    ['safe-identity-established', 'SPACE_UNLOCK_REQUEST']]) {
    const data = type === 'SPACE_SHARE_INVITE' ? { spaceName: 'Books', spaceID: 7, senderReceiveAddress: alice.address }
      : { address: alice.address }
    const command = { id: 0, type, data, response: false }
    await commands.sendCommand(command, contact, mode)
    const opened = value(await inbox.open(publication))
    assert.equal(opened.kind, 'command')
    assert.deepEqual(opened.command, command)
    const msg = await publish(sender.sealCommand({ to: route.to, command,
      from: { kind: mode === 'contact' ? 'address' : 'identity', address: alice.address } }))
    for (const input of [delivered(msg), publication]) {
      const received = value(await receiver.open(input))
      assert(receiver.isCommand(received))
      assert.equal(receiver.status(received), 'VERIFIED')
      assert.equal(received.sender, alice.address)
      assert.deepEqual(JSON.parse(received.cmd), command)
      assert.equal(received.msgType, type === 'SPACE_SHARE_INVITE' ? 'SPACE_SHARE' : 'C2')
    }
  }
})

host('transfer fields and approved reply-only sender metadata', async t => {
  const { alice, bob, route, inbox } = await pair()
  const owner = { ...alice, replyOnly: true }
  const sender = createMailbox(options(owner, bob))
  t.after(() => sender.close())
  const { pub, input } = await stream(sender.seal({ ...route, ...note, kind: 'transfer',
    password: 'synthetic', attachments: [file] }), [parts])
  assert.equal(pub.replyAddressHash, alice.hash)
  const reader = safeFor(t, bob, alice).messaging
  const header = value(await reader.open(input))
  assert.equal(header.msgType, 'SPACE_TRANSFER')
  assert.deepEqual(header.spaceTransfer, { password: 'synthetic' })
  assert.equal(reader.status(header), 'VERIFIED')
  const { prepared } = await safeFor(t, owner, bob).messaging.prepare(bob, {
    ...base(), msgType: 'SPACE_TRANSFER', sender: alice.address, spaceTransfer: { password: 'synthetic' }
  }, [EyesFile.fromFile(local)])
  const sent = await publish(ok(prepared), async writer => {
    value(await writer.encryptNext(plain))
    return ok(descriptor(value(appPlatform.archiveInfo(writer))))
  })
  assert.equal(sent.replyAddressHash, alice.hash)
  assert.equal(value(await inbox.open(delivered(sent))).content.password, 'synthetic')
})

for (const handles of [true, false]) {
  host('worker encryption and reopened saved archive via ' + (handles ? 'key handles' : 'JSON keys'), async t => {
    const { alice, bob, route } = await pair()
    const policy = { workerKeyTransport: handles ? 'handle' : 'jwk' }
    const sender = createMailbox(options(alice, bob, policy))
    t.after(() => sender.close())
    const inbox = createMailbox(options(bob, alice, policy))
    const keys = {}
    const bridge = { acceptsKeyHandle: handles, async transfer(info, usage, key) {
      assert.equal(key instanceof CryptoKey, handles)
      assert.equal(info.addr, bob.hash)
      assert.equal(usage, 'encrypt')
      keys[usage] = await receiveAttachmentKey(structuredClone(key), usage, handles)
      assert.equal(keys[usage].extractable, false)
      return ok()
    }, async transferVerified(binding, key, parts) {
      assert.deepEqual(binding, info)
      assert.equal(key instanceof CryptoKey, handles)
      keys.decrypt = { key: await receiveAttachmentKey(structuredClone(key), 'decrypt', handles), parts }
      assert.equal(keys.decrypt.key.extractable, false)
      return ok()
    } }
    const worker = new Worker({ getEyesEncryptionCryptoKey: async () => keys.encrypt,
      getEyesDecryptionCryptoKey: async () => keys.decrypt })
    t.after(() => worker.wipe())
    let encrypted, info
    const pub = await publish(sender.seal({ ...route, ...note, attachments: [file] }), async writer => {
      info = value(archiveInfo(writer))
      assert.deepEqual(value(multipartInfo(writer)), { iv: b64(raw(info.iv)), key: info.key, fileSize: file.size })
      value(await attachWorker(writer, bridge))
      value(await recordWorkerPart(writer, 0, plain))
      encrypted = await worker.encryptBinaryWithKEK(plain, JSON.parse(descriptor(info)), 0)
      return ok(descriptor(info))
    })
    const opened = value(await inbox.open(delivered(pub)))
    assert.deepEqual(value(await opened.attachments[0].decryptPart(0, encrypted)), plain)
    value(await attachWorker(opened.attachments[0], bridge))
    assert.deepEqual(await worker.decryptBinaryWithKEK(encrypted, JSON.parse(descriptor(info)), 0), plain)
    inbox.close()
    delete keys.decrypt
    const fresh = createMailbox(options(bob, alice, policy))
    t.after(() => fresh.close())
    value(await reopenAttachment(fresh, { ...info, sealedHeader: pub.sealedHeader }, bridge))
    assert.deepEqual(await worker.decryptBinaryWithKEK(encrypted, JSON.parse(descriptor(info)), 0), plain)
  })
}

if (DEPLOYMENT === 'node') host('service notification sender and report verifier agree on fingerprint', async t => {
  const { DropSender, signingFingerprint } = await load('src/notifications/dropSender.ts')
  const { alice, bob, inbox } = await pair()
  const seed = crypto.getRandomValues(new Uint8Array(32))
  const reporter = createReporter({ loadSeed: async () => ok(seed.slice()) }, new AbortController().signal)
  const destination = value(await reportDestination(bob.address))
  assert.deepEqual(destination, await address.nodeAlertDestination(bob.address))
  const fingerprint = await signingFingerprint(b64(seed))
  assert.equal(value(await reporter.fingerprint()), fingerprint)
  const source = new DropSender({ dao: { receiveAddress: { getReceiveAddress: async () => ({
    status: 'active', kind: 'receiveAddress', publicKey: b64(bob.publicKey),
    validationKeys: [{ id: 0, validationKey: b64(bob.validationKey) }]
  }) } } })
  const report = { ...note, timestamp: Date.now() }
  const sealed = await source.prepare(destination, report, b64(seed))
  const item = value(await inbox.open({ recipientHash: bob.hash, sealedHeader: sealed.header, descriptors: [] }))
  assert.equal(item.kind, 'unsigned')
  assert.equal(item.reportFingerprint, fingerprint)
  const pub = await publish(reporter.seal(destination, {
    publicKey: bob.publicKey, validationKeys: [bob.validationKey]
  }, report))
  const reader = safeFor(t, bob, alice).messaging
  const header = value(await reader.open(delivered(pub)))
  assert.equal(header.message, item.body)
  assert.equal(reader.reportFingerprint(header), fingerprint)
  assert.equal(reader.reportFingerprint({ ...header }), undefined)
})

host('federation envelope preserves exact publish retry bytes, descriptors and destination binding', async () => {
  const { alice, bob, sender, route, inbox } = await pair()
  const codec = DEPLOYMENT === 'managed'
    ? await bundleManagedCodec() : await load('src/federation/federationMessageEnvelope.ts')
  const msg = value(await sender.seal({ ...route, ...note, attachments: [file] }))
  let envelope
  let encrypted
  const delivery = {
    async upload(writer) {
      assert.equal(encrypted, undefined)
      encrypted = value(await writer.encryptNext(plain))
      return ok(descriptor(value(archiveInfo(writer))))
    },
    async publish(publication) {
      const { sealedHeader, descriptors, destination } = publication
      assert.equal(destination.addressHash, bob.hash)
      const input = { messageId: 10001, senderAddressHash: alice.hash }
      const wire = DEPLOYMENT === 'node'
        ? codec.encodeFederationEyesMessageEnvelope({ ...input, header: sealedHeader, attachments: descriptors })
        : codec.protocol.encodeMessage({ ...input, sealedHeader, encryptedAttachmentDescriptors: descriptors })
      if (!envelope) {
        envelope = wire
        return bad('unavailable')
      }
      assert.deepEqual(wire, envelope)
      assert.deepEqual(JSON.parse(new TextDecoder().decode(wire)), [1, 10001, alice.hash, sealedHeader, descriptors])
      if (DEPLOYMENT === 'managed') {
        const id = codec.deriveManagedFederationMessageId(bob.hash, wire)
        assert.equal(id, codec.deriveManagedFederationMessageId(bob.hash, envelope))
        assert.notEqual(id, codec.deriveManagedFederationMessageId(alice.hash, wire))
      }
      return ok(codec.decodeFederationEyesMessageEnvelope(wire))
    }
  }
  assert.deepEqual(await msg.deliver(delivery), bad('unavailable'))
  const packet = value(await msg.deliver(delivery))
  const result = value(await inbox.open({ recipientHash: bob.hash, sealedHeader: packet.header, descriptors: packet.attachments }))
  assert.equal(result.sender, alice.address)
  assert.deepEqual(value(await result.attachments[0].decryptPart(0, encrypted)), plain)
  msg.close()
})

host('inbox and portable frames require typed headers and matching command fields', async () => {
  const { alice, bob, inbox } = await pair()
  const cmd = JSON.stringify({ id: 1, type: 'ACTION', response: false })
  for (const extra of [{ msgType: undefined }, { msgType: 'OTHER' }, { msgType: 'C2' }, { cmd },
    { timestamp: undefined }, { subject: undefined }, { message: undefined }]) {
    const header = { ...base(), sender: alice.address, senderValidationKey: b64(alice.validationKey), ...extra }
    const sealed = await readerFixture(bob, header)
    assert.deepEqual(await inbox.open({ recipientHash: bob.hash, sealedHeader: b64(sealed), descriptors: [] }), bad('invalid-message'))
    const file = value(combineFile(sealed, []))
    assert.deepEqual(await inbox.openFile(file), bad('invalid-message'))
  }
})

host('read and write limits match for text and encrypted headers', async () => {
  const { bob, inbox, route, sender } = await pair()
  const message = 'z'.repeat(64 * 1024)
  const full = await publish(sender.seal({ ...route, ...note, body: message }))
  assert.equal(value(await inbox.open(delivered(full))).body, message)
  assert.deepEqual(await sender.seal({ ...route, ...note, body: message + 'z' }), bad('limit-exceeded'))
  for (const extra of [{ message: message + 'z' }, { extension: 'z'.repeat(112 * 1024) }]) {
    const packet = await readerFixture(bob, { ...base(), ...extra })
    const result = await inbox.open({ recipientHash: bob.hash, sealedHeader: b64(packet), descriptors: [] })
    assert.deepEqual(result, bad(extra.message ? 'limit-exceeded' : 'invalid-message'))
  }
})

// The managed service bundles TypeScript and its ESM-only protocol dependency together.
async function bundleManagedCodec() {
  const { build } = app('esbuild')
  const { outputFiles } = await build({
    bundle: true, platform: 'node', format: 'esm', write: false,
    stdin: { resolveDir: resolve(SOURCE, 'server/safe-server'), contents:
      "export * from './lib/federation/federationMessageEnvelope.ts';" +
      "export { protocol } from '@techsologic/federation-privacy-library';" }
  })
  return import('data:text/javascript;base64,' + Buffer.from(outputFiles[0].contents).toString('base64'))
}
