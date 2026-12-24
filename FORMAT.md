# Message formats

All lengths in the binary frames are unsigned 32-bit little-endian byte counts. The content key comes from ML-KEM-1024 and HKDF-SHA-256 with a fresh 16-byte salt, the UTF-8 info string `AES-GCM key derivation` and a 256-bit output. The composite is the salt followed by the 1,568-byte KEM ciphertext. Each AES-GCM ciphertext includes its 16-byte tag.

| Format | Fields in order |
| --- | --- |
| Inbox | One byte equal to 12, header IV, encrypted header length, encrypted header, composite |
| Portable | Total encrypted file bytes as a length, concatenated encrypted files, header IV, encrypted header length, encrypted header, composite |
| Detached whole files | Inbox framing plus a separate ordered collection of whole-file ciphertexts |

The header IV is 12 bytes. The inbox transport uses unpadded Base64URL. A portable file remains binary. The five-field federation envelope belongs to the delivery layer. Preserve its complete bytes and destination for duplicate handling.

## Addresses and signatures

Active addresses use `ul3_<secret>.<encryption commitment>.<verification commitment>`. Commitments are the first 32 Base64URL characters of SHA-256 over the relevant domain, a zero byte and the Base64URL public key. Routing uses the hexadecimal SHA-256 digest of the secret with its own domain and zero separator. The exact domain strings are defined in [address.ts](src/address.ts). Stored 21-character and `ul2_` addresses are readable without granting active sender or routing authority.

The signed bytes are UTF-8 JSON in original property order with `signature` and `kid` removed. Preserve unknown properties for verification. The ML-DSA-65 signature is Base64URL. The optional `senderValidationKey` is inside the signed JSON. The sender address must authenticate this key. Otherwise, when no key is supplied, the directory can provide candidates. The key ID is a lookup hint.

The reply proof hashes the protocol's signing-key text conversion concatenated with the recipient routing hash. [proofSeed](src/signatures.ts) specifies the Buffer decoding, padding and substitutions. The destination, transport IDs and archive descriptors are outside the signed header. The encryption key selects the recipient. A signature alone supplies no independent proof of the outer destination.

Messages carry subject, serialized body, type, timestamp and attachment metadata. An omitted type reads as an ordinary record. A command carries serialized `cmd` data. Invitations also include the shared invitation fields. Verification precedes command parsing. The report proof covers a domain, the destination hash and the serialized report record. Service reports have no contact signing identity.

## Attachments and limits

The sealed file metadata contains name, size, type, Base64URL IV and `encryptedLen`. Whole-file ciphertext uses the full IV and its length includes the tag. Streamed metadata uses the plaintext file length. The archive binding carries the Base64 IV, encapsulation, inbox selector and version. Each part authenticates independently through `@techsologic/data-crypto/attachments`. Version 2 uses the zero-based part index in the final four IV bytes in big-endian order. A storage part numbered 1 uses index 0.

All streamed writes use version 2. The default `counter` read policy accepts version 2 counter parts. `allow-single-iv` also accepts unversioned and version 1 single-IV parts and the deployed single-IV fallback for version 2. Select the policy at the mailbox boundary. Store descriptors verbatim and associate them with the corresponding sealed IV, encapsulation and local inbox.

The writer limits subject to 4 KiB, body to 64 KiB, attachment count to 512, name to 1,024 bytes, MIME type to 256 bytes, attachment metadata to 48 KiB and plaintext header to 112 KiB. Readers accept stored encrypted headers up to 10 MiB and require the exact composite length. Opening a portable file authenticates its header. Each attachment is authenticated on `read()`.

## Greetings

`VX1:` precedes JSON containing `v`, `alg`, `iv` and `ct`. The key is SHA-256 of the exact UTF-8 address. Anyone with the address can read a greeting. Unprefixed greetings are plain text.
