# Secure Messaging

`@techsologic/secure-messaging` seals messages for a key-bound address, verifies signed senders and reads encrypted attachments. It supports browser and Node.js hosts. Applications supply storage, account lifetime, directory lookups and delivery.

| Import | Purpose |
| --- | --- |
| `@techsologic/secure-messaging` | Recipients, signed mailboxes, anonymous sends and portable message files |
| `@techsologic/secure-messaging/platform` | Key storage contracts, address handling, greetings, worker transfers and attachment formats |
| `@techsologic/secure-messaging/reports` | Service reports with a separately verifiable signing fingerprint |

## Send a message

```ts
import { bindRecipient, createMailbox, sealAnonymous } from '@techsologic/secure-messaging'

const mail = createMailbox({ keys, directory, closed: session.closed })

async function send(address, publicKey, from, delivery) {
  const recipient = await bindRecipient(address, publicKey)
  if (!recipient.ok) return recipient

  const prepared = await mail.seal({
    from, to: recipient.value,
    subject: 'Documents', body: 'Your copies are ready.'
  })
  if (!prepared.ok) return prepared

  try {
    return await prepared.value.deliver(delivery)
  } finally {
    prepared.value.close()
  }
}
```

For anonymous messages use `sealAnonymous({ to, subject, body, attachments })` with a bound recipient. The sender needs no mailbox. Both methods return the same prepared-message interface. The example makes one delivery attempt. For retries, retain the prepared object and use the same adapter. If `deliver` returns `outcome-unknown`, check whether the service accepted the message before retrying. A partial upload failure requires cleanup and a fresh seal. See [delivery state](ARCHITECTURE.md#delivery-state).

See the [typed examples](test/examples.ts), [mailbox contracts](src/types.ts) and [platform contracts](src/platform-types.ts).

## Receive a message

`mail.open({ recipientHash, sealedHeader, descriptors })` returns a result. Supply the local inbox hash or its `ul3_` address. Pass the original serialized archive descriptors in attachment order. Each [version 2 binding](FORMAT.md#attachments-and-limits) must carry the inbox hash.

| Result | Application action |
| --- | --- |
| `verified` | Display the authenticated sender. Use `mail.reply(item, draft)` with this exact object and a matching owned address. |
| `unsigned` | Display ordinary content without assigning a contact identity. A report fingerprint identifies a signing key only. |
| `verification-unavailable` on a readable item | Keep the sender claim separate from trusted identity. |
| `command` | Validate the command payload and authorize its sender against the expected contact, participant or authority before execution. |
| `ok: false` with `verification-unavailable` | Leave the command pending for verification. |
| Other failures | Handle the typed reason. No message content is returned. |

A verified signature establishes who signed the header. Application policy determines permissions, freshness, trust and duplicate handling. A transport acknowledgement describes the handoff. The host decides whether to keep an outbox copy and when to mark an item received.

## Files and workers

An upload callback receives one `OutgoingFile` at a time. Use its index to select the original file. Call `encryptNext` for sequential plaintext parts, including one empty part for an empty file. Retry storage with the ciphertext already returned. Call `multipartInfo` for upload initialization or `archiveInfo` for the worker descriptor. A worker uses `attachWorker` instead of the inline writer.

An incoming file exposes `decryptPart`. The platform adapter can supply an authorized worker with the decryption key again after a restart. `reopenAttachment` accepts a stored binding with an optional encrypted sample for selecting among several candidate keys. Combined message files use `mail.sealFile` and `mail.openFile`. Whole-file ciphertexts stored separately can be reframed using `combineFile` and `detachFile`.

## Build and test

Use Node.js 22.12 or newer with Web Crypto.

```sh
npm ci --ignore-scripts
npm test
```

The standalone suite compiles the public examples and invalid-call checks, opens fixed synthetic ciphertexts and exercises the runtime interfaces. It needs no running services or application checkout.

[Architecture and review guide](ARCHITECTURE.md) · [Wire format](FORMAT.md) · Integration instructions in `interop/README.md` in the source repository
