import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createMailbox, sealAnonymous, bindRecipient } from '@techsologic/secure-messaging'
import { addressHash, archiveInfo, attachWorker, openGreeting, sealGreeting, wrapGrant, readGrant,
  reopenAttachment, detachFile, combineFile, multipartInfo } from '@techsologic/secure-messaging/platform'
import { createReporter, reportDestination } from '@techsologic/secure-messaging/reports'
import { pair, options, bad, ok, delivered, publish, stream, b64, raw, file, note, bytes, value, descriptor } from '../test/support.mjs'

globalThis.window = globalThis.self = globalThis
const { SOURCE, DEPLOYMENT } = process.env
const load = path => import(pathToFileURL(resolve(SOURCE, path)).href)
const app = createRequire(resolve(SOURCE, 'client/package.json'))
await import(app.resolve('@angular/compiler'))
const client = 'client/src/app'
const { EyesEncryptionService: Safe } = await load(client + '/services/eyesEncryption.service.ts')
const { EyesEncryptionService: Drop } = await load('client/eyesonly/src/app/services/eyesEncryption.service.ts')
const { EyesFile } = await load(client + '/lib/eyesFile.ts')
const { C2Service } = await load(client + '/services/c2.service.ts')
const { SafeCrypto: Worker } = await load('serviceWorker/src/lib/safeCrypto.ts')
const address = await load(client + '/lib/receiveAddressFormat.ts')
const greetings = await load(client + '/lib/dropGreeting.ts')
const { receiveAttachmentKey } = await import(app.resolve('@techsologic/data-crypto/attachments'))
const safe = new Safe(), drop = new Drop()
const host = (name, fn) => test(DEPLOYMENT + ' | ' + name, fn)
const parts = [bytes(0, 255), bytes(9, 8, 7)]
const plain = bytes(...parts.flatMap(p => [...p]))
const local = new File([plain], file.name, { type: file.type })
const access = { version: 2, signatureAlgorithm: 'Ed25519', signingKeyId: 'synthetic',
  writerAccessId: 'test', spaceAuthorityId: 'test', spaceKeyEpochHash: 'test',
  publicKey: 'synthetic-public', privateKeyPkcs8: 'synthetic-only' }
const base = () => ({ subject: note.subject, message: note.body, msgType: 'RECORD', timestamp: Date.now(), attachments: [] })
const destination = (bob, sealed, descriptors = []) =>
  ({ recipientHash: bob.hash, sealedHeader: b64(sealed.header), descriptors })
const arr = (seal, meta, bob) => ({ key: seal.keyData.b64CompositeCipherText,
  iv: Buffer.from(meta.iv, 'base64url').toString('base64'), addr: bob.hash, v: 2 })
function verifier(alice) {
  return {
    eyesEncrySvc: safe,
    eyesAddrSvc: { getAddressHash: address.receiveAddressHash },
    apiSvc: { getEyesValidationKeys: async hash => hash === alice.hash
      ? [{ id: 0, validationKey: b64(alice.validationKey) }] : [] }
  }
}

host('address generation and readable greetings in both directions', async () => {
  const { alice } = await pair()
  assert.equal(await address.receiveAddressHash(alice.address), alice.hash)
  assert(await address.verifyReceiveAddressPublicKey(alice.address, b64(alice.publicKey)))
  assert(await address.verifyReceiveAddressValidationKey(alice.address, b64(alice.validationKey)))
  const keys = await safe.generateKeys()
  const recipient = await address.createReceiveAddressV3(keys.publicKey, keys.validationKey)
  assert.equal(value(await bindRecipient(recipient.address, raw(keys.publicKey))).addressHash, recipient.addressHash)
  assert.equal(value(await addressHash(recipient.address)), recipient.addressHash)
  const greeting = value(await sealGreeting(alice.address, note.subject))
  assert.equal(await greetings.readDropGreeting(alice.address, greeting), note.subject)
  assert.equal(value(await openGreeting(alice.address, await greetings.encryptDropGreeting(alice.address, note.subject))), note.subject)
})

host('Safe signs a streamed message, worker encrypts, package verifies and reads parts', async t => {
  const { alice, bob, inbox } = await pair()
  const original = { ...base(), sender: alice.address, senderValidationKey: b64(alice.validationKey),
    replyProof: '', extension: { date: 1, chapter: 'δ' } }
  const source = EyesFile.fromFile(local)
  source.setManagedArchiveAccessMaterial(access)
  const sealed = await safe.sealSeparate(original, [source], bob.hash, bob.publicKey, alice.signingKey, 0)
  const info = arr(sealed, original.attachments[0], bob)
  const input = destination(bob, sealed, [descriptor(info)])
  const item = value(await inbox.open(input))
  assert.equal(item.kind, 'verified')
  assert.equal(item.sender, alice.address)
  assert.equal(item.body, note.body)
  assert.deepEqual(value(readGrant(item.attachments[0])), access)
  const worker = new Worker({ getEyesEncryptionCryptoKey: async key => {
    assert.equal(key, info.key)
    return sealed.keyData.aesKey
  }, getEyesDecryptionCryptoKey: assert.fail })
  t.after(() => worker.wipe())
  for (const [i, part] of parts.entries()) {
    const chunk = await worker.encryptBinaryWithKEK(part, JSON.parse(input.descriptors[0]), i)
    assert.deepEqual(value(await item.attachments[0].decryptPart(i, chunk)), part)
  }
})

host('Drop streams anonymous multipart and empty files to package', async () => {
  const { bob, inbox } = await pair()
  const header = base()
  const seal = await drop.sealHeaderForArchives(header, [local, new File([], 'empty.txt')], bob.publicKey)
  const descriptors = header.attachments.map(f => descriptor(arr(seal, f, bob)))
  const opened = value(await inbox.open(destination(bob, seal, descriptors)))
  assert.equal(opened.kind, 'unsigned')
  assert.equal(opened.body, note.body)
  for (const [n, chunks] of [parts, [bytes()]].entries()) {
    for (const [i, part] of chunks.entries()) {
      const chunk = await drop.encryptAttachmentChunk(part, seal.keyData.aesKey, header.attachments[n].iv, i)
      assert.deepEqual(value(await opened.attachments[n].decryptPart(i, new Uint8Array(chunk))), part)
    }
  }
})

for (const mode of ['signed', 'anonymous']) {
  host('package ' + mode + ' to Safe, Drop and worker with byte-for-byte part comparison', async t => {
    const { alice, bob, sender, route } = await pair()
    const attachments = [{ ...file }, { name: 'empty.txt', type: '', size: 0 }]
    if (mode === 'signed') attachments[0].access = value(wrapGrant(access))
    const draft = { ...note, attachments }
    const { pub, ciphertext } = await stream(mode === 'signed' ? sender.seal({ ...route, ...draft })
      : sealAnonymous({ ...draft, to: route.to }), [parts, [bytes()]])
    const { header, keyData } = await safe.unsealSeparate(raw(pub.sealedHeader).buffer, bob.decryptionKey)
    assert.equal(header.message, note.body)
    assert.equal(header.attachments[1].type, 'text/plain')
    assert.equal(header.attachments[0].encryptedLen, file.size)
    if (mode === 'signed') {
      assert.equal(header.kid, 0)
      assert.deepEqual(header.attachments[0].managedArchiveAccess, access)
      assert.equal(header.senderValidationKey, b64(alice.validationKey))
      const reference = await safe.sealSeparate({ ...base(), sender: alice.address }, [], bob.hash,
        bob.publicKey, alice.signingKey, 0)
      assert.equal(header.replyProof, reference.replyProof)
      assert(await safe.verifyHeaderSignature(header, alice.validationKey))
      assert(await drop.verifyHeaderSignature(header, alice.validationKey))
      assert.equal(await C2Service.prototype.checkMessageSenderSignature.call(verifier(alice), header), 'VERIFIED')
    } else {
      assert.deepEqual(Object.keys(header), Object.keys(base()))
      assert.equal(await C2Service.prototype.checkMessageSenderSignature.call(verifier(alice), header), 'UNSIGNED')
    }
    const worker = new Worker({ getEyesEncryptionCryptoKey: assert.fail,
      getEyesDecryptionCryptoKey: async (key, addr) => {
        assert.equal(addr, bob.hash)
        return safe.getCryptoKey(raw(key), bob.decryptionKey, true)
      } })
    t.after(() => worker.wipe())
    for (const [n, chunks] of [parts, [bytes()]].entries()) {
      const archive = JSON.parse(pub.descriptors[n])
      assert.equal(archive.arr.key, keyData.b64CompositeCipherText)
      for (const [i, part] of chunks.entries()) {
        const original = await drop.encryptAttachmentChunk(part, keyData.aesKey, header.attachments[n].iv, i)
        assert.deepEqual(new Uint8Array(original), ciphertext[n][i])
        assert.deepEqual(await worker.decryptBinaryWithKEK(ciphertext[n][i], archive, i), part)
      }
    }
  })
}

host('portable files, signed checklists and detached whole ciphertexts in both directions', async () => {
  const { alice, bob, route, sender, inbox } = await pair()
  const checklist = JSON.stringify([{ id: 1, done: true, data: '🔐' }])
  const meta = { ...base(), msgType: 'CHECKBOX', message: checklist, sender: alice.address,
    senderValidationKey: b64(alice.validationKey), replyProof: '' }
  const empty = new File([], 'empty.txt')
  const fromHost = await safe.seal(meta, [local, empty].map(f => EyesFile.fromFile(f)),
    bob.hash, bob.publicKey, alice.signingKey, 0)
  const item = value(await inbox.openFile(new Uint8Array(fromHost.finalBuffer)))
  assert.equal(item.kind, 'checklist')
  assert.equal(item.author.sender, alice.address)
  assert.equal(item.body, checklist)
  assert.deepEqual(value(await item.attachments[0].read()), plain)
  assert.deepEqual(value(await item.attachments[1].read()), bytes())
  const packet = value(await sender.sealFile({ ...route, subject: note.subject, body: checklist, kind: 'checklist',
    attachments: [{ ...file, bytes: plain }, { name: 'empty.txt', type: '', size: 0, bytes: bytes() }] }))
  for (const service of [safe, drop]) {
    const result = await service.unseal(packet, bob.decryptionKey)
    assert.equal(result.header.message, checklist)
    assert(await service.verifyHeaderSignature(result.header, alice.validationKey))
    assert.deepEqual(result.decryptedFiles.map(b => new Uint8Array(b)), [plain, bytes()])
  }
  const split = value(detachFile(packet, [file.size, 0]))
  const separate = await drop.unsealSeparate(split.header.buffer, split.attachments.map(f => f.buffer), bob.decryptionKey)
  assert.deepEqual(separate.decryptedFiles.map(b => new Uint8Array(b)), [plain, bytes()])
  assert.deepEqual(value(combineFile(split.header, split.attachments)), packet)
})

host('key lookup, invalid binding, unavailable verification and unsigned command handling', async () => {
  const { alice, bob, inbox } = await pair()
  const offline = createMailbox(options(bob, alice, { directory: { verificationKeys: async () => bad('unavailable') } }))
  const send = async (extra, key = alice.signingKey) => destination(bob, await safe.sealSeparate(
    { ...base(), sender: alice.address, ...extra }, [], bob.hash, bob.publicKey, key, 0))
  const lookup = await send({})
  assert.equal(value(await inbox.open(lookup)).kind, 'verified')
  assert.equal(value(await offline.open(lookup)).kind, 'verification-unavailable')
  assert.deepEqual(await inbox.open(await send({ senderValidationKey: b64(bob.validationKey) })), bad('invalid-signature'))
  assert.deepEqual(await inbox.open(await send({}, bob.signingKey)), bad('invalid-signature'))
  const unsigned = await drop.sealHeaderForArchives({ ...base(), msgType: 'C2', cmd: '{}' }, [], bob.publicKey)
  assert.deepEqual(await inbox.open(destination(bob, unsigned)), bad('unverified-command'))
})

host('real command sender and verifier for contact, identity and invitation paths', async () => {
  const { alice, bob, inbox, sender, route } = await pair()
  const contact = { Id: bob.address, inboundAddress: alice.address }
  const lookup = async () => ({ recipientAddress: bob.hash, publicKey: bob.publicKey, displayAddress: bob.address })
  let publication
  const services = verifier(alice)
  Object.assign(services.eyesAddrSvc, {
    resolveVaultxRecipient: lookup, resolveSafeIdentityRecipient: lookup, resolveDirectSafeIdentityRecipient: lookup,
    getSafeIdentityAddress: async () => alice.address,
    getReceiveAddressSigningKey: async () => ({ key: alice.signingKey.slice(), id: 0,
      senderValidationKey: b64(alice.validationKey) })
  })
  Object.assign(services.apiSvc, {
    getSafeSessionGeneration: () => 1, isAuthorized: () => true,
    getEyesPrivateKeys: async () => ({ signingKey: { key: b64(alice.signingKey), id: 0 } }),
    publishMessage: async (recipientHash, _id, sealedHeader, isCommand, _proof, descriptors) => {
      assert(isCommand)
      publication = { recipientHash, sealedHeader, descriptors }
    }
  })
  const commands = Object.assign(Object.create(C2Service.prototype), services, { sessionGeneration: 1 })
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
    const received = (await safe.unsealSeparate(raw(msg.sealedHeader).buffer, bob.decryptionKey)).header
    assert(await commands.verifyCommandMessage(received))
    const reference = (await safe.unsealSeparate(raw(publication.sealedHeader).buffer, bob.decryptionKey)).header
    for (const header of [received, reference]) { delete header.signature; delete header.timestamp }
    assert.deepEqual(received, reference)
    assert.deepEqual(Object.keys(received), Object.keys(reference))
  }
})

host('transfer fields and approved reply-only sender metadata', async () => {
  const { alice, bob, route, inbox } = await pair()
  const sender = createMailbox(options({ ...alice, replyOnly: true }, bob))
  const { pub, input } = await stream(sender.seal({ ...route, ...note, kind: 'transfer',
    password: 'synthetic', attachments: [file] }), [parts])
  assert.equal(pub.replyAddressHash, alice.hash)
  const { header } = await safe.unsealSeparate(raw(pub.sealedHeader).buffer, bob.decryptionKey)
  assert.equal(header.msgType, 'SPACE_TRANSFER')
  assert.deepEqual(header.spaceTransfer, { password: 'synthetic' })
  assert(await safe.verifyHeaderSignature(header, alice.validationKey))
  assert.equal(value(await inbox.open(input)).content.password, 'synthetic')
  const original = await safe.sealSeparate({ ...base(), msgType: 'SPACE_TRANSFER', sender: alice.address,
    spaceTransfer: { password: 'synthetic' } }, [EyesFile.fromFile(local)], bob.hash, bob.publicKey, alice.signingKey, 0)
  const opened = await safe.unsealSeparate(original.header, bob.decryptionKey)
  const info = arr(original, opened.header.attachments[0], bob)
  assert.equal(value(await inbox.open(destination(bob, original, [descriptor(info)]))).content.password, 'synthetic')
})

for (const handles of [true, false]) {
  host('worker encryption and reopened saved archive via ' + (handles ? 'key handles' : 'JSON keys'), async t => {
    const { alice, bob, route } = await pair()
    const policy = { workerKeyTransport: handles ? 'handle' : 'jwk' }
    const sender = createMailbox(options(alice, bob, policy))
    const inbox = createMailbox(options(bob, alice, policy))
    const keys = {}
    const bridge = { acceptsKeyHandle: handles, async transfer(info, usage, key) {
      assert.equal(key instanceof CryptoKey, handles)
      assert.equal(info.addr, bob.hash)
      keys[usage] = await receiveAttachmentKey(structuredClone(key), usage, handles)
      assert.equal(keys[usage].extractable, false)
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
      encrypted = await worker.encryptBinaryWithKEK(plain, JSON.parse(descriptor(info)), 0)
      return ok(descriptor(info))
    })
    const opened = value(await inbox.open(delivered(pub)))
    assert.deepEqual(value(await opened.attachments[0].decryptPart(0, encrypted)), plain)
    value(await attachWorker(opened.attachments[0], bridge))
    assert.deepEqual(await worker.decryptBinaryWithKEK(encrypted, JSON.parse(descriptor(info)), 0), plain)
    inbox.close()
    delete keys.decrypt
    value(await reopenAttachment(createMailbox(options(bob, alice, policy)), info, bridge))
    assert.deepEqual(await worker.decryptBinaryWithKEK(encrypted, JSON.parse(descriptor(info)), 0), plain)
  })
}

if (DEPLOYMENT === 'node') host('service notification sender and report verifier agree on fingerprint', async () => {
  const { DropSender, signingFingerprint } = await load('src/notifications/dropSender.ts')
  const { nodeReportFingerprint } = await load(client + '/lib/nodeReport.ts')
  const { bob, inbox } = await pair()
  const seed = crypto.getRandomValues(new Uint8Array(32))
  const reporter = createReporter({ loadSeed: async () => ok(seed.slice()) }, new AbortController().signal)
  const destination = value(await reportDestination(bob.address))
  assert.deepEqual(destination, await address.nodeAlertDestination(bob.address))
  const fingerprint = signingFingerprint(b64(seed))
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
  const { header } = await safe.unsealSeparate(raw(pub.sealedHeader).buffer, bob.decryptionKey)
  assert.equal(header.message, item.body)
  assert.equal(await nodeReportFingerprint(header, bob.hash), fingerprint)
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
    const sealed = await safe.sealSeparate(header, [], bob.hash, bob.publicKey, alice.signingKey, 0)
    assert.deepEqual(await inbox.open(destination(bob, sealed)), bad('invalid-message'))
    const file = value(combineFile(new Uint8Array(sealed.header), []))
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
    const { aesKey, compositeCipherText } = await safe.getEncryptionKeys(bob.publicKey, true)
    const iv = safe.generateIV()
    const header = new TextEncoder().encode(JSON.stringify({ ...base(), ...extra }))
    const ciphertext = await safe.encrypt(header, aesKey, iv)
    const packet = safe.encodeHeaderOutput(ciphertext, iv, compositeCipherText)
    const result = await inbox.open(destination(bob, { header: packet }))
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
