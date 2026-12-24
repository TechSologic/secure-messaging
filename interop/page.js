import { Buffer } from 'buffer'
import { EyesEncryptionService as Safe } from 'host-client/src/app/services/eyesEncryption.service.ts'
import { EyesEncryptionService as Drop } from 'host-client/eyesonly/src/app/services/eyesEncryption.service.ts'
import { createMailbox, bindRecipient } from '@techsologic/secure-messaging'
import { addressHash, combineFile, generateIdentity } from '@techsologic/secure-messaging/platform'

window.Buffer = Buffer
const ok = value => ({ ok: true, value })
const value = result => {
  if (!result.ok) throw new Error(result.reason)
  return result.value
}
const same = (a, b, label) => { if (a !== b) throw new Error(label) }

globalThis.compare = async () => {
  const safe = new Safe(), drop = new Drop()
  const bob = value(await generateIdentity())
  const to = value(await bindRecipient(bob.address, bob.publicKey))
  const recipientHash = value(await addressHash(bob.address))
  const header = { subject: '文', message: 'Příloha', msgType: 'RECORD', timestamp: Date.now(), attachments: [] }
  const file = new File(['\uFEFFhello'], 'č.txt')
  const plain = Array.from(new Uint8Array(await file.arrayBuffer())).join(',')
  const closed = new AbortController().signal
  const inbox = createMailbox({ closed, keys: {
    decryptionKeys: async () => ok([{ privateKey: bob.decryptionKey.slice() }])
  } })
  const detached = await drop.sealSeparate(structuredClone(header), [file], bob.publicKey)
  const combined = value(combineFile(new Uint8Array(detached.header), detached.attachments.map(x => new Uint8Array(x))))
  const portable = new Uint8Array(await drop.seal(structuredClone(header), [file], bob.publicKey))
  for (const packet of [combined, portable]) {
    const opened = value(await inbox.openFile(packet))
    same(opened.body, header.message, 'body')
    same(value(await opened.attachments[0].read()).join(','), plain, 'whole file')
  }
  for (let i = 0; i < 8; i++) {
    const alice = value(await generateIdentity())
    const sender = createMailbox({ closed, keys: {
      signingKeys: async () => ok({ ...alice, signingKey: alice.signingKey.slice() })
    } })
    const prepared = value(await sender.seal({ from: alice.address, to, subject: header.subject, body: header.message }))
    const pub = value(await prepared.deliver({ publish: async msg => ok(msg) }))
    const bytes = Uint8Array.from(atob(pub.sealedHeader.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0))
    const result = await safe.unsealSeparate(bytes.buffer, bob.decryptionKey)
    const reference = await safe.sealSeparate({ ...header, sender: alice.address, replyProof: '' },
      [], recipientHash, bob.publicKey, alice.signingKey, 0)
    same(result.header.replyProof, reference.replyProof, 'browser reply proof')
    same(await drop.verifyHeaderSignature(result.header, alice.validationKey), true, 'browser signature')
    prepared.close()
    sender.close()
  }
  inbox.close()
  return true
}
