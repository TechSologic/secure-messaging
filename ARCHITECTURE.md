# Architecture and review guide

## Object lifetimes

A recipient is a private association between an immutable public routing handle and a copy of a checked encryption key. `bindRecipient` compares the public key commitment with the address. The application resolves display labels and performs network lookup. Only routing hashes and verification fingerprints reach the publication object.

A mailbox belongs to one account lifetime. Its `closed` signal combines the supplied account signal and explicit closure. An application must abort the supplied signal when switching accounts, revoking consent or expiring a session. Separate operation signals support user cancellation. Plugins receive the combined signal and must honor it before external side effects. Closing prevents new operations and suppresses results from outstanding work. It cannot undo a remote side effect or recall a transferred key.

The mailbox uses a private weak map for reply context. The original item must have a verified sender. The decryption key must match the supplied owner public key, the owned address must commit to that key, and its hash must match the receiving inbox. A reply resolves the exact sender's key again. The key store rechecks local ownership and active status. A copied item or a display name cannot supply that context.

## Review map

| Source | Checks and responsibilities |
| --- | --- |
| [address](src/address.ts) | Address syntax, key commitments, generation and private recipient handles |
| [compose](src/compose.ts) and [signatures](src/signatures.ts) | Allowed content, address and identity signers, reply proof, signed field selection and directory fallback |
| [crypto](src/crypto.ts) and [wire](src/wire.ts) | Recipient exchange, key usage, length checks, authenticated decryption and framing |
| [read](src/read.ts) and [mailbox](src/mailbox.ts) | Sender classification, verified commands, reply provenance and session scope |
| [delivery](src/delivery.ts) and [attachments](src/attachments.ts) | Upload order, descriptor validation, immutable retries, key transfer and part encryption through Data Crypto |
| [greeting](src/greeting.ts) | Address-readable text without sender identity |
| [reports](src/reports.ts) and [report proof](src/report-proof.ts) | Report key commitments, domain-specific proof and display fingerprint |
| [internal](src/internal.ts) | Byte encoding, cancellation and result translation |

## Trusted adapters

- `KeyStore` returns fresh, disposable secret byte arrays. Signing and decryption operations clear their copies, including unused candidates. The application protects durable storage and controls which keys can be returned. Key generation hands ownership of the generated private keys to the application. Clear them after secure storage.
- `Directory` returns candidate public keys. Verification uses the address commitment before accepting a signature. An invalid embedded key ends verification. Applications apply contact and authority policy separately.
- `Delivery` owns the route, delivery ID, upload capability, source files and remote transactions. It must check that its route still matches the publication destination, enforce quotas, complete uploads and return public descriptors. Keep the same adapter for every attempt. A failed partial upload requires cleanup and a fresh seal. A publish retry retains the exact sealed header and ordered descriptor strings. Reconcile an uncertain outcome, especially a cancellation during publication, before retrying.
- `WorkerBridge` transfers keys only to a trusted worker endpoint. The default is a non-extractable, single-usage handle. Set `workerKeyTransport: 'jwk'` only for endpoints requiring JSON key transfer. The worker must import the material with the indicated usage, check the binding and end access on cancellation. A worker writer owns counter sequencing and upload completion.
- Archive grants are confidential application material. The platform adapter wraps JSON-compatible grants and recovers them from opened attachments. The application validates grant semantics and strips local metadata before publication.

## Trust limits

The package does not establish route ownership through the delivery server, trust a sender by name, execute commands or persist replay state. The application pins expected authority identities, checks command schemas, applies permissions and records idempotent outcomes. Report fingerprints require an independent trusted comparison. JavaScript strings, structured clones and engine-managed key objects have no guaranteed erasure. Avoid logging plaintexts, secrets, addresses, grants or worker messages.
