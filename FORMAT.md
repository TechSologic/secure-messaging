# Message formats

All lengths in the binary frames are unsigned 32-bit little-endian byte counts. The composite is a fresh 16-byte salt followed by the 1,568-byte ML-KEM-1024 ciphertext. Each AES-GCM ciphertext includes its 16-byte tag.

Derive independent 256-bit AES-GCM keys from the same ML-KEM secret using HKDF-SHA-256, the composite salt and the following exact UTF-8 `info` strings. The HKDF context separates key uses as described in [RFC 5869 §3.2](https://www.rfc-editor.org/rfc/rfc5869#section-3.2).

| Purpose | HKDF info |
| --- | --- |
| Every sealed header | `unolock/secure-messaging/v1/header` |
| Signed streamed attachments | `unolock/secure-messaging/v1/stream` |
| Anonymous streamed attachments | `unolock/secure-messaging/v1/anonymous` |
| Portable file payloads | `unolock/secure-messaging/v1/portable` |

Only streamed attachment keys are eligible for worker transfer. The earlier shared-key format is incompatible. Archive binding version 2 describes the part counter format independently of these key labels.

| Format | Fields in order |
| --- | --- |
| Inbox | One byte equal to 12, header IV, encrypted header length, encrypted header, composite |
| Portable | Total encrypted file bytes as a length, concatenated encrypted files, header IV, encrypted header length, encrypted header, composite |
| Detached whole files | Inbox framing plus a separate ordered collection of whole-file ciphertexts |

The header IV is 12 bytes. The inbox transport uses unpadded Base64URL. A portable file remains binary. The five-field federation envelope belongs to the delivery layer. Preserve its complete bytes and destination for duplicate handling.

## Addresses and signatures

Addresses use `ul3_<secret>.<encryption commitment>.<verification commitment>`. Commitments are the first 32 Base64URL characters of SHA-256 over the relevant domain, a zero byte and the Base64URL public key. Routing uses the hexadecimal SHA-256 digest of the secret with its own domain and zero separator. The exact domain strings are defined in [address.ts](src/address.ts).

The signed bytes are UTF-8 JSON in original property order with `signature` and `kid` removed. Preserve unknown properties for verification. The ML-DSA-65 signature is Base64URL. Signed inbox headers carry the recipient routing hash and encryption-key fingerprint; the reader checks both against its local inbox and selected private key. Signed portable files carry the encryption-key fingerprint, checked against the selected private key. The optional `senderValidationKey` is inside the signed JSON. The sender address must authenticate this key. Otherwise, when no key is supplied, the directory can provide candidates. The key ID is a lookup hint.

The reply proof hashes the protocol's signing-key text conversion concatenated with the recipient routing hash. [proofSeed](src/signatures.ts) specifies the Buffer decoding, padding and substitutions. Transport IDs and archive descriptors remain outside the signed header. The signed audience fields bind a verified header to its intended recipient independently of the outer delivery route.

Every header requires a subject, serialized body, `msgType`, timestamp and attachment list. Portable files accept `RECORD` and `CHECKBOX`. The inbox also accepts `SPACE_TRANSFER`, `C2` and `SPACE_SHARE`. Only `C2` and `SPACE_SHARE` carry the required serialized `cmd` data. Invitations also include the shared invitation fields. Verification precedes command parsing. The report proof covers a domain, the destination hash and the serialized report record. Service reports have no contact signing identity.

## Attachments and limits

The sealed file metadata contains name, size, type, Base64URL IV and `encryptedLen`. Whole-file ciphertext uses the full IV and its length includes the tag. Streamed metadata uses the plaintext file length.

Each streamed attachment requires a version 2 archive binding. Its `arr` object contains `v: 2`, the Base64 IV in `iv`, the Base64URL composite in `key` and the lowercase hexadecimal inbox hash in `addr`. The descriptor must match the header and local inbox. Store it verbatim. Each part authenticates independently through `@techsologic/data-crypto/attachments`. The final four IV bytes contain the zero-based part index in big-endian order. Storage part 1 uses index 0.

Readers and writers enforce the same limits. The subject may contain up to 4 KiB and the body up to 64 KiB. The attachment list allows up to 512 entries and 48 KiB of serialized metadata. Each name may contain up to 1,024 bytes and each MIME type up to 256 bytes. The plaintext header limit is 112 KiB. The encrypted header adds a 16-byte tag. Readers require the exact composite length.

Signed portable files include `digest`, the unpadded Base64URL SHA-256 digest of the whole plaintext. The reader checks this after AES-GCM decryption and before returning bytes.

Signed streamed attachments require `partSize` and `partDigests` in the encrypted, signed file metadata. The first plaintext part sets `partSize` up to 10 MiB. Each entry in `partDigests` is the unpadded Base64URL SHA-256 digest of one plaintext part in zero-based order. For a nonempty file the list has exactly `ceil(size / partSize)` entries. Each part has exactly `partSize` bytes except for a possibly shorter last part. An empty file has `partSize` zero and a single digest of the empty plaintext. Anonymous files omit all digest fields.

The 48 KiB limit includes the digest lists across all files. At 10 MiB per part, a 5 GiB file needs 512 entries and its JSON digest array occupies 23,553 bytes. The writer checks projected limits before upload and exact limits when sealing. Smaller parts increase metadata usage.

For a verified header, the receiver checks the index and expected part length, authenticates the AES-GCM ciphertext and checks the plaintext digest at that index before releasing bytes. Parts may be read in any order. Serving a byte range requires the complete intersecting parts. A successful range read says nothing about availability of the remaining parts.

## Greetings

`VX1:` precedes JSON containing `v`, `alg`, `iv` and `ct`. The key is SHA-256 of the exact UTF-8 address. Anyone with the address can read a greeting. Unprefixed greetings are plain text.
