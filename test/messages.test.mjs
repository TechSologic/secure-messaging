import assert from 'node:assert/strict'
import { test } from 'node:test'
import { bindRecipient, createMailbox, sealAnonymous } from '@techsologic/secure-messaging'
import { addressHash, isActiveAddress, openGreeting, sealGreeting } from '@techsologic/secure-messaging/platform'
import { encapsulate } from '../dist/crypto.js'
import { url } from '../dist/internal.js'
import { frame, inboxFrame, openFrame } from '../dist/wire.js'
import { bad, delivered, identity, note, ok, options, pair, publish, raw, b64, value } from './support.mjs'

test('recipient and sender key bindings and address syntax', async () => {
  const { alice, bob, sender, route } = await pair()
  assert(isActiveAddress(alice.address))
  for (const address of ['A'.repeat(21), 'ul2_' + 'B'.repeat(43) + '.' + 'C'.repeat(32)]) {
    assert.deepEqual(await addressHash(address), bad('invalid-address'))
    assert(!isActiveAddress(address))
    assert.deepEqual(await bindRecipient(address, bob.publicKey), bad('invalid-address'))
  }
  assert.deepEqual(await bindRecipient(alice.address, bob.publicKey), bad('key-mismatch'))
  assert.deepEqual(await sender.seal({ ...note, ...route, to: { ...route.to } }), bad('invalid-address'))
  const different = createMailbox(options({ ...alice, signingKey: bob.signingKey }, bob))
  assert.deepEqual(await different.seal({ ...note, ...route }), bad('key-mismatch'))
  const mismatched = createMailbox(options({ ...alice, validationKey: bob.validationKey }, bob))
  assert.deepEqual(await mismatched.seal({ ...note, ...route }), bad('key-mismatch'))
})

test('signed note binds the reply pair and preserves serialized Unicode', async () => {
  const { alice, bob, sender, inbox, route } = await pair()
  const pub = await publish(sender.seal({ ...route, ...note }))
  const opened = value(await inbox.open(delivered(pub)))
  assert.equal(opened.kind, 'verified')
  assert.equal(opened.sender, alice.address)
  assert.equal(opened.body, note.body)
  assert.equal(pub.replyAddressHash, undefined)
  const reply = await publish(inbox.reply(opened, note))
  assert.equal(reply.destination.addressHash, alice.hash)
  assert.equal(value(await sender.open(delivered(reply))).sender, bob.address)
  for (const original of [{ ...opened }, {}, null]) assert.deepEqual(await inbox.reply(original, note), bad('route-changed'))
  assert.deepEqual(await sender.reply(opened, note), bad('route-changed'))
  assert.deepEqual(await inbox.reply(opened, { ...note, ...route }), bad('route-changed'))
})

test('unsigned sends omit trusted identity and reject privileged fields', async () => {
  const { inbox, route } = await pair()
  const draft = { ...note, to: route.to }
  const opened = value(await inbox.open(delivered(await publish(sealAnonymous(draft)))))
  assert.equal(opened.kind, 'unsigned')
  assert(!('sender' in opened))
  assert.deepEqual(await inbox.reply(opened, note), bad('route-changed'))
  for (const name of ['sender', 'from', 'signature', 'cmd', 'command', 'senderValidationKey', 'nodeReport',
    'replyProof', 'recipientHash', 'recipientKeyFingerprint']) {
    assert.deepEqual(await sealAnonymous({ ...draft, [name]: 'x' }), bad('invalid-message'))
  }
})

test('identity commands require a verified key, directory misses stay retryable', async () => {
  const { alice, bob, sender, inbox, route } = await pair()
  const command = { id: 0, type: 'ACTION', response: false, data: { note: 'test' } }
  const identity = { kind: 'identity', address: alice.address }
  const pub = await publish(sender.sealCommand({ from: identity, to: route.to, command }))
  assert.equal(pub.kind, 'command')
  const item = value(await inbox.open(delivered(pub)))
  assert.equal(item.kind, 'command')
  assert.deepEqual(item.command, command)
  const offline = createMailbox(options(bob, alice, { directory: { verificationKeys: async () => bad('unavailable') } }))
  assert.deepEqual(await offline.open(delivered(pub)), bad('verification-unavailable'))
  const embedded = await publish(sender.sealCommand({ from: { ...identity, kind: 'address' }, to: route.to, command }))
  assert.equal(value(await offline.open(delivered(embedded))).kind, 'command')
})

test('signed messages and commands reject another inbox even when key lookup ignores its selector', async () => {
  const alice = await identity(), bob = await identity(), carol = await identity()
  const sender = createMailbox(options(alice, bob))
  const intended = createMailbox(options(bob, alice))
  const wrong = createMailbox(options(carol, alice))
  const permissive = createMailbox(options(carol, alice, { keys: {
    decryptionKeys: async () => ok([{ privateKey: carol.decryptionKey.slice() }])
  } }))
  const signal = new AbortController().signal
  async function reseal(publication) {
    const { header } = await openFrame(options(bob, alice), inboxFrame(publication.sealedHeader), bob.hash, signal)
    const keys = await encapsulate(carol.publicKey, false)
    return { recipientHash: carol.hash, sealedHeader: url(await frame(header, keys.headerKey, keys.composite)), descriptors: [] }
  }
  const message = await publish(sender.seal({ from: alice.address, to: bob.recipient, ...note }))
  const command = await publish(sender.sealCommand({ from: { kind: 'address', address: alice.address },
    to: bob.recipient, command: { id: 9, type: 'ACTION', response: false, data: {} } }))
  for (const publication of [message, command]) {
    assert.equal(value(await intended.open(delivered(publication))).sender, alice.address)
    const relayed = await reseal(publication)
    assert.deepEqual(await wrong.open(relayed), bad('invalid-message'))
    assert.deepEqual(await permissive.open({ ...relayed, recipientHash: bob.hash }), bad('invalid-message'))
  }
})

test('framing limits and authenticated input errors release no plaintext', async () => {
  const { sender, route, inbox } = await pair()
  const input = delivered(await publish(sender.seal({ ...note, ...route })))
  const data = raw(input.sealedHeader)
  for (const offset of [0, 1, 13, 17, data.length - 1]) {
    const copy = data.slice()
    copy[offset] ^= 1
    assert.deepEqual(await inbox.open({ ...input, sealedHeader: b64(copy) }), bad('invalid-message'))
  }
  assert.deepEqual(await inbox.open({ ...input, sealedHeader: b64(data.slice(1)) }), bad('invalid-message'))
  for (const extra of [{ subject: 'é'.repeat(2049) }, { body: 'x'.repeat(65537) },
    { attachments: Array(513).fill({ name: 'x', type: '', size: 0 }) }]) {
    assert.deepEqual(await sender.seal({ ...route, ...note, ...extra }), bad('limit-exceeded'))
  }
})

test('mailbox lifetime covers keys, prepared delivery and a delayed lookup', async () => {
  const { alice, bob, route } = await pair()
  const controller = new AbortController()
  const host = options(alice, bob, { closed: controller.signal })
  const mailbox = createMailbox(host)
  const prepared = value(await mailbox.seal({ ...route, ...note }))
  const key = alice.signingKey.slice()
  host.keys.signingKeys = async () => {
    controller.abort()
    return ok({ ...alice, signingKey: key })
  }
  assert.deepEqual(await mailbox.seal({ ...route, ...note }), bad('closed'))
  assert(key.every(b => b === 0))
  assert.deepEqual(await prepared.deliver({ publish: assert.fail }), bad('closed'))
  assert.deepEqual(await mailbox.open({}), bad('closed'))
  assert.deepEqual(await sealAnonymous({ ...note, to: route.to }, AbortSignal.abort()), bad('cancelled'))
})

test('greeting keeps the exact address and accepts unprefixed content', async () => {
  const a = await identity(), b = await identity()
  const greeting = value(await sealGreeting(a.address, note.subject))
  assert.equal(value(await openGreeting(a.address, greeting)), note.subject)
  assert.deepEqual(await openGreeting(b.address, greeting), bad('invalid-message'))
  assert.equal(value(await openGreeting(a.address, 'Hello')), 'Hello')
})
