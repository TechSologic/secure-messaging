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

A verified signature establishes who signed the header. Signed inbox messages also bind the header to the selected recipient key and inbox; signed portable files bind it to the selected key. Application policy determines permissions, freshness, trust and duplicate handling. A transport acknowledgement describes the handoff. The host decides whether to keep an outbox copy and when to mark an item received.

## Files and workers

An upload callback receives one `OutgoingFile` at a time. Use its index to select the original file. Call `multipartInfo` for upload initialization and `encryptNext` for each sequential plaintext part. UnoLock uses 10 MiB parts. Only the final part may be shorter. An empty file has one empty part. Retry storage with the ciphertext already returned.

For signed uploads, `seal()` checks the sender first. After upload, `deliver()` requests a fresh signing key copy to sign the ordered SHA-256 hashes inside the encrypted header. A failed signature prevents publication. The host must clean up any uploaded parts. Publication retries reuse the original signed bytes.

On a verified message, `decryptPart(index, bytes)` checks the full part against its sender-signed hash before returning any plaintext. A video player can seek directly to any part and slice the requested range after success. For a complete file, read every index from zero through `partCount - 1` and require exactly `size` bytes. Anonymous messages carry no sender claim.

### Trusted workers

- For a signed upload, call `archiveInfo` and `attachWorker`, then await `recordWorkerPart(file, index, plaintext, signal)` for each source part before transferring its buffer. Record each index once. A key handoff alone cannot complete the upload.
- For signed reads, implement `WorkerBridge.transferVerified`. Pass its confidential part list and binding with the matching key to the trusted worker. Use `decryptVerifiedPart` on each full encrypted part before caching plaintext, playing a range or saving a file. Keep the list out of public archive descriptors.
- To restart a worker, call `attachWorker` again on the opened file. To reopen a saved attachment, supply the binding and original `sealedHeader` to `reopenAttachment`. For an anonymous attachment, an encrypted part sample also works without the header.

See the [typed worker examples](test/examples.ts). The [key derivation and signed stream format](FORMAT.md) require updated readers and writers. Earlier ciphertexts use different keys.

Combined message files use `mail.sealFile` and `mail.openFile`. A signed portable file verifies its whole-file digest on `read()`. Use `combineFile` and `detachFile` for separately stored whole-file ciphertexts.

## Install from GitHub

Use the full commit ID in the dependency URL and commit the resulting lockfile.
The archive includes JavaScript and declarations in `dist/` so installation
works with lifecycle scripts disabled.

```sh
npm install --save-exact "https://codeload.github.com/TechSologic/secure-messaging/tar.gz/$COMMIT"
```

## Build and test

Use Node.js 22.12 or newer with Web Crypto. Run `npm run build` after editing `src/` and commit the generated `dist/` files with the source.

```sh
npm ci --ignore-scripts
npm test
```

The standalone suite compiles the public examples and invalid-call checks, opens fixed synthetic ciphertexts and exercises the runtime interfaces. It needs no running services or application checkout.

[Architecture and review guide](ARCHITECTURE.md) · [Wire format](FORMAT.md) · Integration instructions in `interop/README.md` in the source repository
