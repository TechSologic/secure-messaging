# Secure Messaging

`@techsologic/secure-messaging` is a private, type-only design draft. No runtime implementation or published release is provided.

Seal a message for an established contact and verify the pinned sender and recipient before releasing plaintext. The federation library handles transport and discovery. Keep contact authorization and signing decisions here.

See the [public declarations](src/index.d.ts). The application supplies a live consent session from @techsologic/consent-key-management. The standalone checks use a [test-only session declaration](test/session.d.ts) excluded from the package exports.

## Try the interface

Read the [examples](test/examples.ts) and [compile-time boundary checks](test/boundaries.ts).
Use the pinned TypeScript development dependency to check this repository independently.

```sh
npm ci --ignore-scripts
npm test
```

## Object responsibilities

A contact binds the verified recipient, and each `SealedMessage` owns its original recipient binding and sealed bytes. Pass a copy to the delivery plugin on every attempt. Reject delivery after the session closes or the pinned contact changes. Keep retry decisions with the caller.

## Platform plugins

Call `contact.seal(body)` once, then pass a `MessageDelivery` plugin to `sealed.deliver(delivery)`. The package seals the message for the established recipient. The host forwards those bytes unchanged, honors cancellation and reports failure. Retry the same sealed bytes under the existing delivery rules. A successful handoff does not prove recipient acceptance. Contact pinning and signature checks stay in the package.

## Data compatibility

Five-element wrapper, sealed header, signed field selection, sender identity and attachment descriptors. Preserve complete wrapper bytes for idempotency.

Preserve existing encodings and reader rejection rules. Do not rewrite data on read. Before adopting an implementation, read historical samples with the new reader, read new outputs with supported old readers and test edit, reopen and rollback across versions. Compare recovered content and envelope rules for randomized ciphertext. Type checks alone cannot establish data compatibility.

## Origin

Extracted from the UnoLock managed client design at commit
`1726ffca037ec6f53696efd2a616294a36e98184` in `design/security-packages`.
That repository retains the managed integration tests and fixed synthetic samples.
The declarations in this repository are the working design for this component.
