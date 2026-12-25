# Architecture and review guide

## Object lifetimes

A recipient is a private association between an immutable public routing handle and a copy of a checked encryption key. `bindRecipient` compares the public key commitment with the address. The application resolves display labels and performs network lookup. Only routing hashes and verification fingerprints reach the publication object.

A mailbox belongs to one account lifetime. Its `closed` signal combines the supplied account signal and explicit closure. An application must abort the supplied signal when switching accounts, revoking consent or expiring a session. Separate operation signals support user cancellation. Plugins receive the combined signal and must honor it before external side effects. Closing prevents new operations and suppresses results from outstanding work. It cannot undo a remote side effect or recall a transferred key.

The mailbox uses a private weak map for reply context. The original item must have a verified sender. The decryption key must match the supplied owner public key, the owned address must commit to that key, and its hash must match the receiving inbox. A reply resolves the exact sender's key again. The key store rechecks local ownership and active status. A copied item or a display name cannot supply that context.

## Review map

| Source | Checks and responsibilities |
| --- | --- |
| [address](src/address.ts) | Address syntax, key commitments, generation and private recipient handles |
| [compose](src/compose.ts) and [signatures](src/signatures.ts) | Allowed content, address and identity signers, reply proof, signed recipient audience and directory fallback |
| [crypto](src/crypto.ts) and [wire](src/wire.ts) | Recipient exchange, authenticated encryption, shared header limits, required message types, command data and framing |
| [recipient keys](src/recipient-keys.ts) | Candidate selection, authentication and cleanup of private key copies |
| [read](src/read.ts) and [mailbox](src/mailbox.ts) | Sender classification, verified commands, reply provenance and session scope |
| [delivery](src/delivery.ts) | Upload order, publication retries and cancellation |
| [descriptors](src/descriptors.ts) | Version 2 archive binding checks for uploads and reads |
| [attachments](src/attachments.ts) and [parts](src/parts.ts) | Writer lifetime, worker handoff, part geometry, digest verification and part encryption through Data Crypto |
| [greeting](src/greeting.ts) | Address-readable text without sender identity |
| [reports](src/reports.ts) and [report proof](src/report-proof.ts) | Report key commitments, domain-specific proof and display fingerprint |
| [internal](src/internal.ts) | Byte encoding, cancellation and result translation |

## Delivery state

| State | Allowed operation | Result |
| --- | --- | --- |
| Prepared | Start delivery | Upload each file in order. Prepare one frozen publication. |
| Busy | Wait for the current attempt | A second delivery call returns `unavailable`. |
| Ready | Retry with the same adapter | Reuse the exact header and descriptors. No uploads repeat. |
| Finished | Close the handle | Success, a partial upload failure or closure prevents another send. |

For signed streams, preparation checks ownership and discards the signing key copy. Until the first delivery finishes or the handle closes, the library retains the private draft and grants needed to construct the signed header. Each uploaded part contributes one digest. After the last upload, the library rechecks the sender with a fresh key copy, signs the header once and encrypts it. Only the completed publication and adapter identity are needed for retry. The library never buffers an entire streamed file.

A callback can fail before returning a promise or reject it later. Key-store exceptions return `key-unavailable`. A directory outage leaves sender verification unavailable. The command handler receives no payload in that case.

Before handoff, cancellation prevents publication. After `publish` starts, an exception, interruption or loss of acknowledgement returns `outcome-unknown`. The caller must reconcile the attempt before retrying with the same delivery ID or capability. An explicit failure from `publish` retains the complete publication for retry while the handle is open. Acknowledged success consumes the handle even if cancellation prevents returning its receipt.

## Trusted adapters

- `KeyStore` returns fresh, disposable secret byte arrays. Signing and decryption operations clear their copies, including unused candidates. The application protects durable storage and controls which keys can be returned. Key generation hands ownership of the generated private keys to the application. Clear them after secure storage.
- `Directory` returns candidate public keys. Verification uses the address commitment before accepting a signature. An invalid embedded key ends verification. Applications apply contact and authority policy separately.
- `Delivery` owns the route, delivery ID, upload capability, source files and remote transactions. It must check that its route still matches the publication destination, enforce quotas, complete uploads and return public descriptors. A failed partial upload requires cleanup and a fresh seal.
- `WorkerBridge` receives only a streamed attachment key. The header and portable payload keys use separate HKDF contexts and remain non-extractable. The default worker key is a non-extractable, single-usage handle. Set `workerKeyTransport: 'jwk'` only for endpoints requiring JSON key transfer. The worker must import the material with the indicated usage, check the binding and end access on cancellation.
- A worker writer owns counter sequencing and upload completion. Handoff consumes the inline write capability even if the worker fails to acknowledge. The sender's adapter must pass each actual source part to `recordWorkerPart` exactly once. The library does not accept digest claims from storage.
- Signed reads require `transferVerified`. The trusted worker receives only the selected file's signed size, part size and digest list alongside its binding and key. A worker with direct key access is responsible for using `decryptVerifiedPart` on all paths, including cached data, before releasing a range. Reopening a saved signed attachment checks the original header, recipient, signature, composite and IV. An anonymous sample can select only the separate anonymous key.
- Archive grants are confidential application material. The platform adapter wraps JSON-compatible grants and recovers them from opened attachments. The application validates grant semantics and strips local metadata before publication.

## Trust limits

The package does not establish route ownership through the delivery server, trust a sender by name, execute commands or persist replay state. The application pins expected authority identities, checks command schemas, applies permissions and records idempotent outcomes. Only a verified sender authenticates the attachment digests. Each successful part read checks the requested bytes. For downloads the application must also require all parts in order and the exact total length. Report fingerprints require an independent trusted comparison. JavaScript strings, structured clones and engine-managed key objects have no guaranteed erasure. Avoid logging plaintexts, secrets, addresses, grants or worker messages.
