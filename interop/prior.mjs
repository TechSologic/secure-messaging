import { contentDigest } from '@techsologic/data-crypto/proofs'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { createMailbox, sealAnonymous } from '@techsologic/secure-messaging'
import { b64, raw, pair, stream, plainFixture, file, value, options, descriptor, note, bytes } from '../test/support.mjs'
globalThis.window = globalThis.self = globalThis
const load = path => import(pathToFileURL(resolve(process.env.SOURCE, path)).href)
const { EyesEncryptionService: Safe } = await load('src/app/services/eyesEncryption.service.ts')
const { EyesEncryptionService: Drop } = await load('eyesonly/src/app/services/eyesEncryption.service.ts')
const { EyesFile } = await load('src/app/lib/eyesFile.ts')
const safe = new Safe(), drop = new Drop()
const parts = [bytes(0, 1, 255), bytes(3, 4)]
const original = () => ({ subject: note.subject, message: note.body, msgType: 'RECORD',
  timestamp: 1700000000000, attachments: [] })

test('signed Safe message, portable file and streamed Drop archive from original writers', async () => {
  const { alice, bob } = await pair()
  const fixture = ml_kem1024.keygen(new Uint8Array(64).fill(7))
  const hash = (await contentDigest('unolock-receive-address-v2-public-key\0' + b64(fixture.publicKey), 'base64url')).slice(0, 32)
  const recipient = { ...bob, publicKey: fixture.publicKey, decryptionKey: fixture.secretKey,
    address: bob.address.replace(bob.address.split('.')[1], hash) }
  const mailbox = createMailbox(options(recipient, alice))
  const fileObject = new File([plainFixture], file.name, { type: file.type })
  const header = { ...original(), sender: alice.address, replyProof: '', senderValidationKey: b64(alice.validationKey) }
  const signed = await safe.sealSeparate(structuredClone(header), [], bob.hash, fixture.publicKey, alice.signingKey, 0)
  const packet = await safe.seal(structuredClone(header), [EyesFile.fromFile(fileObject)], bob.hash,
    fixture.publicKey, alice.signingKey, 0)
  const meta = original()
  const sealed = await drop.sealHeaderForArchives(meta, [fileObject], fixture.publicKey)
  const info = { addr: bob.hash, key: sealed.keyData.b64CompositeCipherText,
    iv: Buffer.from(meta.attachments[0].iv, 'base64url').toString('base64'), v: 2 }
  const ciphertext = await Promise.all(parts.map((part, i) =>
    drop.encryptAttachmentChunk(part, sealed.keyData.aesKey, meta.attachments[0].iv, i)))
  const input = { recipientHash: bob.hash, sealedHeader: b64(sealed.header), descriptors: [descriptor(info)] }
  const signedInput = { ...input, sealedHeader: b64(signed.header), descriptors: [] }
  assert.equal(value(await mailbox.open(signedInput)).sender, alice.address)
  const archived = value(await mailbox.openFile(new Uint8Array(packet.finalBuffer)))
  assert.equal(archived.author.sender, alice.address)
  assert.deepEqual(value(await archived.attachments[0].read()), plainFixture)
  const item = value(await mailbox.open(input))
  for (const [i, chunk] of ciphertext.entries()) {
    assert.deepEqual(value(await item.attachments[0].decryptPart(i, new Uint8Array(chunk))), parts[i])
  }
  if (process.env.SAVE_FIXTURES === '1') {
    writeFileSync('test/fixtures/messages.json', JSON.stringify({ signedInput, sender: alice.address,
      portable: b64(packet.finalBuffer), input, ciphertext: ciphertext.map(b64) }, null, 2) + '\n', { flag: 'wx' })
  }
})

test('original Safe and Drop readers open freshly sealed messages and attachments', async () => {
  const { bob, alice, sender, route } = await pair()
  const draft = { ...note, attachments: [file] }
  for (const signed of [true, false]) {
    const sealed = signed ? sender.seal({ ...draft, ...route }) : sealAnonymous({ ...draft, to: route.to })
    const { input, ciphertext } = await stream(sealed, [parts])
    const { header, keyData } = await safe.unsealSeparate(raw(input.sealedHeader).buffer, bob.decryptionKey)
    assert.equal(header.message, note.body)
    if (signed) assert(await safe.verifyHeaderSignature(header, alice.validationKey))
    for (const [i, part] of parts.entries()) {
      const chunk = await drop.encryptAttachmentChunk(part, keyData.aesKey, header.attachments[0].iv, i)
      assert.deepEqual(new Uint8Array(chunk), ciphertext[0][i])
    }
  }
  const packet = value(await sender.sealFile({ ...route, ...note, attachments: [{ ...file, bytes: plainFixture }] }))
  for (const service of [safe, drop]) {
    const { header, decryptedFiles } = await service.unseal(packet, bob.decryptionKey)
    assert.equal(header.message, note.body)
    assert.deepEqual(new Uint8Array(decryptedFiles[0]), plainFixture)
  }
})

test('stored header without a message type and single-IV archive without a version or address', async () => {
  const { EyesEncryptionService } = await load('single/eyesEncryption.service.ts')
  const original = new EyesEncryptionService()
  const { alice, bob } = await pair()
  const fileObject = new File([plainFixture], file.name, { type: file.type })
  const meta = { subject: 'Attachment', message: note.body, timestamp: 1700000000000, attachments: [] }
  const fixture = ml_kem1024.keygen(new Uint8Array(64).fill(7))
  const sealed = await original.sealSeparate(meta, [fileObject], fixture.publicKey)
  const iv = raw(meta.attachments[0].iv)
  const ciphertext = await original.encrypt(plainFixture.buffer, sealed.keyData.aesKey, iv)
  const descriptorValue = { key: sealed.keyData.b64CompositeCipherText, iv: Buffer.from(iv).toString('base64') }
  const input = { recipientHash: bob.hash, sealedHeader: b64(sealed.header), descriptors: [descriptor(descriptorValue)] }
  const opts = options(bob, alice, { attachmentReads: 'allow-single-iv',
    keys: { decryptionKeys: async () => ({ ok: true, value: [{ privateKey: fixture.secretKey.slice() }] }) } })
  const opened = value(await createMailbox(opts).open(input))
  assert.equal(opened.content.kind, 'message')
  assert.equal(opened.body, note.body)
  assert.deepEqual(value(await opened.attachments[0].decryptPart(0, new Uint8Array(ciphertext))), plainFixture)
  if (process.env.SAVE_SINGLE_FIXTURE === '1') {
    writeFileSync('test/fixtures/single.json', JSON.stringify({ input, ciphertext: b64(ciphertext) }, null, 2) + '\n', { flag: 'wx' })
  }
})
