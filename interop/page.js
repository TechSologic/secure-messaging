import { Buffer } from 'buffer'
import { SafeMessagingService } from 'host-client/src/app/services/safe-messaging.service.ts'
import { EyesFile } from 'host-client/src/app/lib/eyesFile.ts'
import { DropMessagingService } from 'host-client/eyesonly/src/app/services/drop-messaging.service.ts'
import { bindRecipient as bindDrop } from 'drop-package'
import { createMailbox, bindRecipient } from '@techsologic/secure-messaging'
import { addressHash, combineFile, detachFile, generateIdentity } from '@techsologic/secure-messaging/platform'
import { inboxFrame, openFrame } from '../dist/wire.js'
import { dropUpload, safeHost } from './fixtures.mjs'

window.Buffer = Buffer
const ok = value => ({ ok: true, value })
const value = result => {
  if (!result.ok) throw new Error(result.reason)
  return result.value
}
const same = (a, b, label) => { if (a !== b) throw new Error(label) }
const encode = key => btoa(String.fromCharCode(...key)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
async function identity() {
  const keys = value(await generateIdentity())
  return { ...keys, hash: value(await addressHash(keys.address)) }
}

async function publish(prepared) {
  try { return value(await prepared.deliver({ publish: async msg => ok(msg) })) }
  finally { prepared.close() }
}

globalThis.compare = async () => {
  const bob = await identity()
  const to = value(await bindRecipient(bob.address, bob.publicKey))
  const header = { subject: '文', message: 'Příloha', msgType: 'RECORD', timestamp: Date.now(), attachments: [] }
  const file = new File(['\uFEFFhello'], 'č.txt')
  const plain = new Uint8Array(await file.arrayBuffer()).join(',')
  const closed = new AbortController().signal
  const keys = { decryptionKeys: async () => ok([{ privateKey: bob.decryptionKey.slice() }]) }
  const inbox = createMailbox({ closed, keys })
  const recipient = value(await bindDrop(bob.address, bob.publicKey))
  const { publication, uploaded } = await dropUpload(DropMessagingService, { address: bob.address, recipient },
    { subject: header.subject, body: header.message }, [file])
  const unsigned = value(await inbox.open(publication))
  same(unsigned.kind, 'unsigned', 'Drop sender')
  same(unsigned.body, header.message, 'Drop body')
  same(value(await unsigned.attachments[0].decryptPart(0, uploaded[0])).join(','), plain, 'Drop attachment')
  for (let i = 0; i < 8; i++) {
    const alice = await identity()
    const safe = safeHost(SafeMessagingService, alice, bob, encode).messaging
    const reader = safeHost(SafeMessagingService, bob, alice, encode).messaging
    const draft = { ...header, sender: alice.address }
    if (i === 0) {
      const portable = new Uint8Array(await safe.sealFile(bob, draft, [EyesFile.fromFile(file)]))
      const split = value(detachFile(portable, [file.size]))
      for (const packet of [value(combineFile(split.header, split.attachments)), portable]) {
        const opened = value(await inbox.openFile(packet))
        same(opened.body, header.message, 'portable body')
        same(opened.author.sender, alice.address, 'portable sender')
        same(value(await opened.attachments[0].read()).join(','), plain, 'whole file')
      }
    }
    const sender = createMailbox({ closed, keys: {
      signingKeys: async () => ok({ ...alice, signingKey: alice.signingKey.slice() })
    } })
    const pub = await publish(value(await sender.seal({ from: alice.address, to, subject: header.subject, body: header.message })))
    const reference = await publish((await safe.prepare(bob, draft, [])).prepared)
    const proofs = []
    for (const { sealedHeader, descriptors } of [pub, reference]) {
      const received = value(await reader.open({ recipientHash: bob.hash, sealedHeader, descriptors }))
      same(reader.status(received), 'VERIFIED', 'browser signature')
      same(received.sender, alice.address, 'browser sender')
      const opened = await openFrame({ keys }, inboxFrame(sealedHeader), bob.hash, closed)
      if (!opened.header.replyProof) throw new Error('missing browser reply proof')
      proofs.push(opened.header.replyProof)
    }
    same(proofs[0], proofs[1], 'browser reply proof')
    safe.ngOnDestroy()
    reader.ngOnDestroy()
    sender.close()
  }
  inbox.close()
  return true
}
