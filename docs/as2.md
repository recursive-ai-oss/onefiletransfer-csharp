# AS2 messages and receipts

The message layer between a file and an HTTP body, for AS2 (RFC 4130) with S/MIME (RFC 8551), CMS (RFC 5652), compression (RFC 5402, RFC 3274), multiple attachments (RFC 6362) and receipts (RFC 8098). Sending over HTTP, delayed receipts, resending and duplicate detection are not part of this layer. The implementation is not Drummond certified.

## Partner profiles

A profile names the partner, lists the certificates it may sign with and the ones to encrypt to, says how to send and what to require of what arrives.

| Setting | Default |
|---|---|
| sign, encrypt | yes |
| compression | none (before or after signing) |
| digest | SHA-256 |
| content cipher | AES-256 CBC |
| key transport to RSA | OAEP with SHA-256 (PKCS #1 v1.5 by choice) |
| receipt asked for | signed |
| required of incoming messages | signature and encryption |
| digests accepted | SHA-256, SHA-384, SHA-512 |
| ciphers accepted | AES CBC and GCM, 128 to 256 bits |

- SHA-1 is used or accepted only when the profile names it. Triple DES is accepted when named and cannot be used to send. MD5 and RC2 are refused.
- Names are 1 to 128 printable ASCII characters, case-sensitive, quoted on the wire when they hold a space, quote or backslash (RFC 4130 §6.2).
- A signature counts only when its certificate is one of the partner's, octet for octet, and valid at the time of receipt. No chain is built and certificates carried in a message add nothing. Several certificates may be listed for a rollover. Our own keys all decrypt; the first valid one signs.

## Order of layers

Sending: payload, then compression (before signing), then the signature, then compression (after signing), then encryption. Receiving accepts signature and compression in either order, each at most once, and encryption only as the outermost layer.

Signatures are sent as `multipart/signed` with a detached signature. The opaque `application/pkcs7-mime; smime-type=signed-data` form is accepted.

The content type of a CMS layer is read from the CMS itself, not from `smime-type`. Nothing may follow a CMS structure, or the closing boundary of a signed multipart other than line breaks (RFC 4130 §5.2.2).

## Canonical form

Headers we write use CRLF. Content is sent as binary and is never rewritten: a `text/*` payload has to be given with CRLF line ends. On receipt, digests are taken over the bytes as they arrived, headers included; nothing is re-serialised.

## The integrity check (MIC)

| Message | Bytes covered | Source |
|---|---|---|
| signed, any combination | the signed entity, MIME headers and body. When compressed before signing that is the compressed entity | RFC 4130 §7.3.1, RFC 5402 §4.1 |
| unsigned, encrypted | the decrypted entity, headers and content | RFC 4130 §7.3.1 |
| unsigned, compressed | the uncompressed entity, headers and content | RFC 5402 §4.2, §4.3 |
| unsigned, not encrypted or compressed | the content alone, without headers | RFC 4130 §7.3.1 |

A signed message's MIC uses the signature's digest. For an unsigned message the first requested algorithm the profile allows is used, else the profile's digest (RFC 4130 §7.4.3 suggests SHA-1; we honour the request instead).

The field is written as `sha1`, `sha-256`, `sha-384` or `sha-512`; both spellings are read.

## Incoming messages

A message that can be attributed to a partner is returned whether or not it is accepted, so that a receipt can be sent. Content is offered only after every check has passed. A missing AS2-From, AS2-To or Message-ID, an unknown pair of names, or a body over the size limit is an error with no receipt.

| Refused because | Disposition (`processed/error:` unless shown) |
|---|---|
| the content does not match its signature | `integrity-check-failed` |
| the signer is not the partner, or its certificate is not valid now | `authentication-failed` |
| a required signature or encryption is missing; a digest or cipher is not allowed | `insufficient-message-security` |
| not encrypted to our key, or decryption fails | `decryption-failed` |
| decompression fails or passes the size limit | `decompression-failed` |
| malformed MIME or CMS, or over another limit | `unexpected-processing-error` |
| a required MIC algorithm or receipt protocol is not supported | `failed/failure: unsupported MIC-algorithms` or `unsupported format` |

### Encrypted with CBC and no good signature

CBC encryption has no integrity of its own: anyone holding a captured message can alter it, send it again and read what the receipt says about the padding. So once a CBC message has been decrypted, and until a signature has verified, every refusal is reported as `decryption-failed`, without a Received-content-MIC, exactly like bad padding.

- A partner that sends an encrypted but unsigned message to a profile that requires signatures therefore sees `decryption-failed`, not `insufficient-message-security`. The same goes for an unreadable signature, an unsupported digest, a damaged or oversized plaintext and an unsupported receipt request. The local `Failure` has the true reason.
- `integrity-check-failed` and `authentication-failed` are still reported, without a MIC, when the decrypted data is itself the `multipart/signed` entity, whose closing boundary has to end it. In the opaque form, or with compression around the signature, they too become `decryption-failed`.
- A cipher the profile does not allow is refused before any key is used and keeps `insufficient-message-security`.
- AES-GCM authenticates the ciphertext, so none of this applies to it.

Success cannot be hidden. A profile that does not require signatures gives up this protection, since an altered message that still parses is accepted. Timing is not equalised.

File names are the sender's text and may hold separators or `..`. Resolve them through the user's session before using them. The delivery URL of a delayed receipt also comes from the sender; check it against the profile before connecting.

## Receipts

`multipart/report` with a text part and a `message/disposition-notification` part, signed when the sender asked for a signed receipt, failures included (RFC 4130 §7.3.1). The human-readable text never carries internal error detail.

A received receipt proves delivery only when all of these hold: the AS2 names match; its signature verifies with a partner certificate (required if a signed receipt was asked for); the disposition is processed with at most a warning; Original-Message-ID names the message sent (angle brackets ignored); and the Received-content-MIC, compared in constant time, matches (required for signed receipts).

## Streaming and limits

Content over 1 MiB is held in temporary files, readable by the owner only and deleted on close. They hold decrypted data, so the spool directory should be private. A message being built or opened can need a few times its size in disk space. Memory does not grow with the size, except for AES-GCM, which the platform only offers over a whole buffer (256 MiB limit by default).

| Limit | Default |
|---|---|
| incoming body | 4 GiB |
| decrypted or decompressed content of one layer | 4 GiB |
| AES-GCM message | 256 MiB |
| receipt | 1 MiB |
| parts of a multipart body | 100 |
| headers of one entity | 64 KiB, 100 fields |

The decompression bound is the size limit: DEFLATE's own ratio is at most about 1032 to 1.

## Behaviour observed with OpenSSL 3.5.5

`openssl cms` opens and verifies what is built here, and messages it builds are accepted, including RSA v1.5 and OAEP, AES CBC and GCM, streamed BER, compression in both orders, opaque signatures, SHA-1 and Triple DES. Its `-verify` on a whole `multipart/signed` file whose signed part is binary reconstructed different bytes and failed; verifying the detached signature over the part's bytes succeeds.
