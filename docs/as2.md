# AS2

The message layer between a file and an HTTP body, for AS2 (RFC 4130) with S/MIME (RFC 8551), CMS (RFC 5652), compression (RFC 5402, RFC 3274), multiple attachments (RFC 6362) and receipts (RFC 8098). The first part of this page is the message layer between a file and an HTTP body; the second, from "Exchanging messages", is the server and the client that carry it. The implementation is not Drummond certified.

## Partner profiles

A profile names the partner, lists the certificates it may sign with and the ones to encrypt to, says how to send and what to require of what arrives.

| Setting | Default |
|---|---|
| sign, encrypt | yes |
| compression | none (before or after signing) |
| digest | SHA-256 |
| content cipher | AES-256 CBC |
| key transport to RSA | PKCS #1 v1.5 (OAEP with SHA-256 by choice) |
| receipt asked for | signed |
| required of incoming messages | signature and encryption |
| digests accepted | SHA-256, SHA-384, SHA-512 |
| ciphers accepted | AES CBC and GCM, 128 to 256 bits |

- SHA-1 is used or accepted only when the profile names it. Triple DES is accepted when named and cannot be used to send. MD5 and RC2 are refused.
- Names are 1 to 128 printable ASCII characters, case-sensitive, quoted on the wire when they hold a space, quote or backslash (RFC 4130 §6.2).
- A signature counts only when its certificate is one of the partner's, octet for octet, and valid at the time of receipt. No chain is built and certificates carried in a message add nothing. Several certificates may be listed for a rollover. Our own keys all decrypt; the first valid one signs.

An elliptic-curve certificate of our own has to do key agreement to open what is encrypted to it. **Windows binds a certificate that may sign to signing only**, so there the key is exported and imported again for agreement, and its export policy has to allow that. A certificate that cannot is refused when the key pair is made.

An RSA private key that can be exported is loaded by OneCrypto from its bytes, which the key pair holds in memory: OneCrypto evens out the timing of PKCS #1 v1.5 decryption only for such a key. A key that cannot be exported is used where it is; a small difference in timing then remains, so have partners use RSA-OAEP with it where they can. `As2KeyPair.HasEvenDecryptionTiming` tells which applies.

A key cannot be exported when it is in a token or a store that does not let it out, and, **on Windows and macOS, when it comes from a PKCS#12 file loaded without `X509KeyStorageFlags.Exportable`**, which `X509CertificateLoader` leaves out unless asked. Load such a file with `As2KeyPair.FromPkcs12File` or `FromPkcs12`, which ask for it (ASP.NET Core configuration does the same):

```csharp
var us = new As2Identity { Name = "Acme", Keys = [As2KeyPair.FromPkcs12File("acme.pfx", password)] };
```

A certificate from the Windows certificate store or the macOS keychain keeps the export policy it was imported with. PEM files need nothing. Only the recipient entry that names our certificate is opened.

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

Where the profile requires encryption and the outermost layer is something else, the message is refused before anything is verified or expanded.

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
| incoming body | 720 MiB |
| all messages not yet verified, on disk and in memory / from one address | 2 GiB / 1.5 GiB |
| time for a request to arrive | 1 h |
| decrypted or decompressed content of one layer | 4 GiB |
| decompression before a signature has verified | 100 times the message, or 16 MiB |
| AES-GCM message | 256 MiB |
| receipt | 1 MiB |
| parts of a multipart body | 100 |
| headers of one entity | 64 KiB, 100 fields |

The body limit is for what HTTP carries, not for the file. A 512 MiB file fits, signed and encrypted, whether the sender sends it as binary, as this library does, or as base64 inside the encryption, which makes it about 701 MiB. A body that is base64 once more on top of that does not fit.

### Expansion before a signature has verified

Anyone who knows the two AS2 names can send a message, so what messages hold before their signature has verified is bounded together: the body as received and its decoded, decrypted and decompressed copies (`As2Limits.MaxUnverifiedBytes`, and `MaxUnverifiedBytesPerAddress` for one address, an IPv6 /64 counting as one). A message that finds no room is answered `503` with `Retry-After` and is to be sent again; one that alone needs more than one address may hold gets `413`, or a failure receipt if it is found out while opening. Under CBC encryption, running out of room after decryption gets `decryption-failed` like any other failure there. A message that nothing vouches for, such as an unsigned one from a partner that may send those, counts until its request is over. Partners behind one proxy share one address's room. A signed and encrypted message needs about twice its size, so raise the three figures together for large files. A request that has not arrived whole after `MaxReceiveTime` is dropped. A signature that verifies frees the room at once.

Encrypting to our certificate proves nothing about the sender, so until a signature has verified, decompression may produce at most 100 times the size of the message as received, or 16 MiB where that is more (`MaxUnverifiedExpansionRatio`, `UnverifiedExpansionAllowanceBytes`). Over that the message gets `decompression-failed` (`decryption-failed` if it was encrypted with CBC). This applies to compression around a signature and to unsigned messages. Content compressed inside a signature that verified is bounded by the size limit only.

Ordinary EDI stays far below the ratio: documents whose lines vary compress a few times to a few tens of times. A file that is one line repeated can compress several hundred times; up to 16 MiB it passes anyway. A partner that sends larger files of that kind should compress before signing, or have the limit raised.

## Behaviour observed with OpenSSL 3.5.5

`openssl cms` opens and verifies what is built here, and messages it builds are accepted, including RSA v1.5 and OAEP, AES CBC and GCM, streamed BER, compression in both orders, opaque signatures, SHA-1 and Triple DES. Its `-verify` on a whole `multipart/signed` file whose signed part is binary reconstructed different bytes and failed; verifying the detached signature over the part's bytes succeeds.

## Exchanging messages

```csharp
var us = As2Identity.FromPemFiles("Globex", "globex.pem", "globex.key");
var acme = As2Partner.FromPemFile("Acme", "acme.pem");
await using var server = As2Server.Listen(4080, us, [acme], Storage.Local("files"),
    onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} sent {path}"));
await server.RunAsync();

// On Acme's side.
var globex = As2Partner.FromPemFile("Globex", "globex.pem", url: "http://edi.example.com:4080/");
await As2Client.SendFileAsync(As2Identity.FromPemFiles("Acme", "acme.pem", "acme.key"), globex, "order.edi");
```

Given a storage target, `Listen` needs no users: each partner's files go to a directory named by its `UserName`, else its AS2 name, which has to be usable as a file name. `FromPemFile` takes the first certificate in the file only, so that a chain does not make its authority a signer; during a rollover set `SigningCertificates` to both.

`As2Server.Listen` takes messages and delayed receipts; `As2Client` sends. The server is written against the HTTP handler seam (`As2Handler`), so another web server can carry it. It takes `POST` at any path, over plain HTTP or TLS. Signatures and encryption protect a message either way; TLS also hides the names and headers. The client uses `HttpClient`, validates server certificates and follows no redirect.

### Partners and users

A partner's files go to a user like any other login's: after the message has passed its checks, the server asks the authenticator for the user of a `PartnerCredential`, whose name is the profile's `UserName`, else its AS2 name. Configured users answer under their name; a callback authenticator has to handle the credential type, and one that only takes passwords refuses it.

The credential carries no secret. The profile is what authenticates a partner, through the certificates it pins; the provider only says where the files live and what may be done there. A TLS client certificate is not used for this: the certificates AS2 partners sign with are seldom issued for TLS client authentication, and pinning them a second time in the user list would add nothing.

A profile that does not require signatures gives the files of anyone who can reach the server, and knows the two names, to that user.

### Storing what arrives

Attachments go to `InboundDirectory` below the user's root (the root by default) through the user's session, so permissions, quota, the pre-commit hook and the upload event apply to each file.

- A file name holding `/` or `\`, or one the virtual file system refuses (`..`, device names, `:` and so on), refuses the whole message. An attachment without a name is stored as `as2-` followed by the safe characters of the Message-ID.
- Nothing is replaced by default: a taken name becomes `name (2).ext`, then `(3)`. With `OverwriteExisting`, and for a partner whose user has the Overwrite permission, a file replaces an earlier one (without it both are kept), but two attachments of one message never replace each other.
- A positive receipt is built only after every file is committed. A refusal by permission, quota or the pre-commit hook, and a storage failure, give `processed/error: unexpected-processing-error` and leave no file of the message.
- Several attachments are stored together or not at all: each is written and passes the pre-commit hook before any is published, and if publishing one fails the ones published are removed; upload events are raised only once all are in place. The stores have no transaction across files, so another reader can see a file that is then removed, and a crash in between leaves it. With `OverwriteExisting`, a file that replaced an earlier one stays.

### HTTP responses

| Case | Response |
|---|---|
| synchronous receipt, positive or negative | 200 with the receipt (RFC 4130 §7.6) |
| delayed receipt asked for | 200, then the receipt is posted |
| no receipt asked for | 200; 400 when refused; 503 when storage failed |
| missing or malformed AS2 headers | 400 |
| unknown partner, or not addressed to us | 403 |
| a delayed receipt URL the profile does not list | 403, before the body is read |
| backing off after failures | 429 with `Retry-After` |
| too large | 413 |
| the same message still being processed, too many sessions, the store failing, or none of our certificates valid for a signed receipt | 503 |

For CBC messages without a good signature the response, like the receipt, is the same whatever went wrong. The audit event has the true reason.

### Back-off and limits

Unknown names, the dispositions `authentication-failed`, `integrity-check-failed`, `insufficient-message-security` and `decryption-failed`, `decompression-failed` where no signature had verified, and receipts that are not the partner's count as failed logins for the peer's address and the partner's user name, with the back-off of the shared limits. Which count is decided by what the peer is told, never by the hidden reason. Checking a message or receipt is the login here, so no more are checked at once for one address than logins may be in progress, fewer after a failure; the rest wait their turn once they have arrived, and are answered 503 with `Retry-After` if none comes within the time to log in. A message that is accepted keeps its turn until it has logged in the partner's user, so others still being checked never turn it away. Connection limits and request timeouts are the shared ones, and `MaxFileBytes` also bounds a message and what it decompresses to, where it is lower than the AS2 limits.

### Delayed receipts

The URL for a delayed receipt comes from the message, so the server connects only to a URL listed whole in the partner's `ReceiptDeliveryUrls` (empty by default); anything else refuses the message. Redirects are not followed. A receipt is posted up to 3 times, 2 seconds apart and doubling, for connection failures, 408, 429 and 5xx. A partner that never got it sends its message again and is sent the same receipt.

When the server stops, receipts still being posted have until the caller's cancellation token is cancelled (`As2Server.StopAsync`, `As2Handler.StopAsync`), then are given up and reported to `OnError`. Disposing without stopping gives them 10 seconds.

A receipt posted to us is matched to a waiting message by partner and Original-Message-ID and then checked as above. It uses up the waiting message only if it can be the partner's: readable, for that message, and signed by the partner when a signed receipt was asked for. An authentic receipt that reports a failure, or returns another integrity check, is delivered to `OnReceipt` with its `Failure`. A receipt that matches nothing, is repeated or comes under another partner's name is refused (404). An unsigned receipt, when that is all that was asked for, can be made up by anyone who knows the names and the Message-ID.

### Sending

The client posts the same bytes under the same Message-ID up to 3 times when the partner cannot be reached, its answer cannot be read, or it answers 408, 429 or 5xx (RFC 4130 §5.5). Other statuses are final. A receipt that reports a failure is returned to the caller and never a reason to send again. Sending the file anew later builds a different message, so it needs a new Message-ID.

### Messages received twice, and what is remembered

Nothing is stored a second time in either of two cases:

- **The same Message-ID** from the same partner, for which files have been stored. The message is verified like any other, then answered with the receipt given the first time, byte for byte (RFC 4130 §5.5). This is what a sender's retry after a lost receipt looks like.
- **The same signed content under another Message-ID.** No signature covers the Message-ID, so a signed message is also recognised by what its signature does cover: the signed attributes, which normally hold the content's digest and the signing time, or the content itself when there are none. The receipt says `processed/warning: duplicate-document`, names the Message-ID just received and carries the integrity check, so a sender takes it as delivered.

Sending a file again on purpose works: signing it again gives a new signing time, so it is a new message. Two exceptions follow from the rule. A partner that signs without a signing time cannot send identical content twice; the second copy is answered as a duplicate. The signing time is in whole seconds, so identical content signed twice for one partner within the same second counts as one message.

**Unsigned messages are protected by their Message-ID only**, which anyone holding a copy can change. Require signatures (the default) where that matters. The records are kept per partner: do not give two partner profiles the same signing certificate, or a message accepted under one name is new under the other.

Refused messages are not remembered, so a corrected or retried one is processed.

Received receipts, signature digests and sent messages still waiting for their receipts are kept in an `IAs2Store`. A server and the clients sending for it must share it. A store that fails on lookup refuses the message with 503.

- **In memory** (`As2MemoryStore`), the default: nothing to set up. It holds the latest 10,000 of each, and **a restart forgets them**: a message sent again, signed or not, is stored again, and a delayed receipt for an earlier message matches nothing.
- **On disk** (`As2FileStore`): give `Listen` a folder, or set the store in the settings. Use it for anything that matters.

```csharp
As2Server.Listen(4080, us, [acme], Storage.Local("files"), onUpload: handle, stateDirectory: "as2-state");

// Or, to share it with the clients that send, in the same process:
using var store = new As2FileStore("as2-state");
```

In ASP.NET Core set `as2:stateDirectory`. Implement `IAs2Store` over a database to share the records between machines.

### The store on disk

- **Kept for** 90 days, and at most 100,000 received messages and 10,000 sent ones (`maxReceived`, `maxSent`, `maxAge`); the oldest go first. A message sent again after that is new.
- **One process, one instance** uses a folder. A second is refused when it opens it, so a new server process must wait until the old one has stopped. A client in another process cannot share a server's folder. Use a local disk: the lock does not hold on every network file system.
- **A killed process** loses nothing that was recorded. A record it was writing is dropped at the next start. A damaged record is skipped (`DamagedBytes` counts what was), and never stops the store from opening.
- **A power failure** can lose the records being written at that moment. On a file system that does not keep a new file's name until its folder is flushed, which .NET cannot ask for, it can also lose the records in the newest file, up to about 8 MiB.
- **Between storing a file and recording its message** there is a moment in which a killed process or a failed write leaves the file stored and the message unknown. Sent again, it is stored a second time.
- **Files** are readable by their owner only and are named by number. Names and IDs from partners are kept only as SHA-256 digests in the records of received messages; a sent message's ID and partner name, and our receipts, are kept as they are. Keep the folder out of any storage that users or partners can reach.
- **Size:** 100,000 signed receipts took about 400 MB; opening them took under 2 seconds and about 40 MB of memory once open (indicative, Linux x64). Each record is flushed to disk before the message is answered, so the disk sets the rate.

A delayed receipt is taken off the waiting list before `OnReceipt` is called, so that it counts once. A process killed between the two has received the receipt and not told the application.

## Interoperability

Checked by running the products, on loopback, with `tests/Interop/As2/openas2.sh` and `pyas2.sh` (see each script for usage; `tools/fetch-as2-peers.sh` fetches the pinned releases).

| Peer | Exchanged, both directions | Verified |
|---|---|---|
| OpenAS2 4.16.0 on Java 21 | signed and encrypted (AES-256 CBC, SHA-256); signed receipts, synchronous and delayed; compression before and after signing | the integrity check, by each side on the other's receipts; files byte for byte |
| pyas2lib 1.4.4 | signed and encrypted; signed synchronous receipts | the same |

Observed:

- OpenAS2 4.16.0, when a send fails (no answer, or 503), sends the message again under a **new** Message-ID and signs it again. That is a new message to any AS2 receiver, so a file whose receipt was lost is stored a second time, under another name. Its `as2_message_id_format` setting keeps the ID when it names only things that do not change, such as `$msg.attributes.filename$`; it is then answered with the original receipt, also after our server restarted, and takes it. Such an ID must still be unique for each message.
- OpenAS2 4.16.0 opens RSA-OAEP. It does not open AES-GCM (AuthEnvelopedData): it stores the encrypted bytes and answers `processed`. Only the integrity check in the receipt reveals it, and it fails as it should. Use a CBC cipher with it.
- pyas2lib 1.4.4 cannot open RSA-OAEP and reports `decryption-failed`, which is why PKCS #1 v1.5 is the default.
- pyas2lib 1.4.4 turns a bare CR or LF in a payload into CRLF while building a message, and then finds that the receipt's integrity check does not match its own. Binary content from it arrives changed.
