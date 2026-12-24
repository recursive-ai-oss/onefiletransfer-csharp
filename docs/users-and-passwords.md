# Users, passwords, keys and certificates

Every provider gives the same `User`:

| Provider | Takes |
|---|---|
| `StaticUserProvider` (code or JSON configuration) | passwords, public keys, client certificates, access keys |
| `PasswordFileUserProvider` | passwords, public keys, client certificates by fingerprint, access keys |
| `AuthorizedKeysUserProvider` | public keys from `authorized_keys` files |
| `ClientCertificateUserProvider` | client certificates, mapped by your own code |
| `CallbackAuthenticator` | whatever your code accepts |

`CompositeUserProvider` asks several in order.

## Password hashes

A password is stored as PBKDF2 ([RFC 8018](https://www.rfc-editor.org/rfc/rfc8018)) in a [PHC string](https://c2sp.org/phc-strings):

```
$pbkdf2-sha256$i=600000$<salt>$<hash>
```

| Part | Rule |
|---|---|
| Function | `pbkdf2-sha256` or `pbkdf2-sha512` (HMAC-SHA-256 or -512) |
| `i` | Iterations, decimal, 1 to 10 000 000 |
| Salt | Base64 without padding, 4 to 64 bytes. New hashes use 16 random bytes |
| Hash | Base64 without padding, 32 or 64 bytes for SHA-256, 64 for SHA-512 |

The password's UTF-8 bytes are hashed as they are, without Unicode normalisation. It may be at most 4096 characters.

New hashes use 600 000 iterations with SHA-256, or 220 000 with SHA-512, following the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Salting and the stored cost follow [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html). Each string carries its own parameters, so the defaults can rise while older hashes keep working.

Make a hash in code:

```csharp
string passwordHash = PasswordHash.Create("the password");
```

or from a shell:

```sh
python3 -c 'import base64, getpass, hashlib, os
salt = os.urandom(16)
key = hashlib.pbkdf2_hmac("sha256", getpass.getpass().encode(), salt, 600000)
b64 = lambda b: base64.b64encode(b).decode().rstrip("=")
print(f"$pbkdf2-sha256$i=600000${b64(salt)}${b64(key)}")'
```

## Secrets at rest

A password hash allows offline guessing. An access key's secret is stored **in clear**: signature schemes such as AWS Signature Version 4 need the secret itself to check a request, so it cannot be hashed. Let only the server's account (and whoever edits the file) read a file holding either, for example `chmod 600 users`.

## Refusals

An unknown name, a disabled user, a user without the kind of credential offered and a wrong credential give the same answer. Each password check also does the same amount of hashing: as much as the costliest hash among the provider's users needs, for each hash function in use. Hashes made at different times therefore do not show which names exist.

A composite provider goes on to the next provider after a refusal. To disable a user, disable them in every provider that knows them.

## Fields

| JSON | Password file | Meaning | Default |
|---|---|---|---|
| `name` | before the first `:` | 1 to 256 characters; no control characters, `:`, `{`, `}`, or space at either end. Compared exactly | required |
| `passwordHash` | first word after `:`, or `*` | The hash | no password login |
| `authorizedKeys` | `publickey=TYPE:BASE64`, repeatable | [Public keys](#public-keys). A JSON entry is a whole `authorized_keys` line, options included; the password file takes no options | none |
| `certificates` | `certificate=SHA256`, repeatable | [Client certificates](#client-certificates). The password file takes fingerprints only | none |
| `accessKeys` | `key=ID:SECRET`, repeatable | Access key pairs. Visible ASCII, up to 256 characters; an id has no `/ , : =` | none |
| `storage` | `storage=NAME` | A storage target's name | `default` |
| `directory` | `directory=PATH` | A directory inside the one the target gives the user; `{user}` stands for the name | none |
| `permissions` | `permissions=a,b` | `read`, `write`, `overwrite`, `delete`, `list`, `mkdir`, `all`, `none` | all |
| `quotaBytes` | `quota=BYTES` | Quota | none |
| `enabled` | `enabled=false` | `false` refuses every login, by any credential | `true` |

Storage targets are defined by the application, which passes them in by name:

```csharp
var targets = new Dictionary<string, Storage> { ["default"] = Storage.Memory() };
var users = StaticUserProvider.FromJsonFile("users.json", targets);
```

With one target, pass it alone: `StaticUserProvider.FromJsonFile("users.json", storage)`. A target decides where each user's root is (by default a directory named after them); `directory` can only go further down from there. A name that is not a valid file name cannot be used with a per-user target.

## JSON configuration

```json
{
  // Comments and trailing commas are allowed.
  "users": [
    {
      "name": "alice",
      "passwordHash": "$pbkdf2-sha256$i=600000$...$...",
      "accessKeys": [ { "accessKeyId": "AKIDEXAMPLE", "secretAccessKey": "..." } ],
      "storage": "default",
      "directory": "inbox",
      "permissions": [ "read", "list" ],
      "quotaBytes": 1073741824,
      "enabled": true
    }
  ]
}
```

Property names are case-sensitive; unknown and repeated ones are errors. A `password` property is refused. The file is read once, and may be at most 16 MiB. Errors are `UserConfigurationException` with the JSON path or line, and never repeat a value.

## Password file

UTF-8, one user a line, words separated by spaces or tabs. Lines that are empty or start with `#` are ignored. Values contain no spaces. A name may.

```
# name:hash [option=value ...]
alice:$pbkdf2-sha256$i=600000$...$... permissions=read,list quota=1073741824
backup:* key=AKIDEXAMPLE:... directory=incoming
mallory:$pbkdf2-sha256$i=600000$...$... enabled=false
```

A line is at most 8192 characters, the file 16 MiB. The file must end with a line end. Errors name the line and never repeat its content.

### Changes

The file is looked at on every login and read again when its time or size has changed.

- It is taken once it has been left alone for a second (`SettleTime`), and only if it did not change while being read. An empty file, or one not ending in a line end, is taken as unfinished.
- A file that is bad, unreadable or gone leaves the users read last in force. The problem goes to `OnReloadFailed` once and stays in `LastReloadError`. Deleting the file therefore revokes nobody: to remove all users, leave a file with only a comment.
- **To change it safely, write a new file and rename it over the old one.** Editing in place works, but a writer that stops for over a second just after a line end leaves a shorter file that looks complete.
- `Reload()` reads the file at once and throws if it cannot.

Sessions already open keep the `User` they logged in with, until the application
[ends them](storage-and-users.md#ending-a-users-sessions).

## Public keys

The protocol verifies that the peer holds the private key before it asks; a provider only decides whether that key may sign in as that user. Lines follow "AUTHORIZED_KEYS FILE FORMAT" in OpenSSH's [sshd(8)](https://man.openbsd.org/sshd.8):

```
[options] keytype base64-key [comment]
```

Key types: `ssh-ed25519`, `ssh-rsa` (1024 bits or more), `ecdsa-sha2-nistp256`/`384`/`521`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`/`nistp384`, `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`. A line may be 256 KiB. A security key (`sk-`) has to be touched: a signature made without its user present is refused.

As in sshd, **a line ends at LF only**, and only space and tab separate fields. CRLF files work. A carriage return in the middle of a line does not end it: in the comment it is part of the comment, so text after it is not a key of its own, and in the options the line is refused. A line with a NUL is refused.

`AuthorizedKeysUserProvider.Fingerprint` gives the fingerprint `ssh-keygen -l` prints.

### Options

Option names are case-insensitive. Values are in double quotes, with `\"` for a quote. A line whose options cannot be honoured is not used, since ignoring a restriction would grant more than was written.

| Option | Here |
|---|---|
| `from="patterns"` | Honoured against the peer's address: addresses, CIDR blocks, `*` and `?` wildcards, `!` to exclude. **No host names are looked up**: a positive host name never matches, and a line with a negated one is refused. Once only |
| `expiry-time="YYYYMMDD[HHMM[SS]][Z]"` | Honoured: not accepted from that moment. Local time without `Z`; a date alone means its first moment. With several, the earliest counts |
| `command="internal-sftp"` | Accepted: it confines the key to file transfer, which is all there is here. Once only |
| any other `command=` | **Refused**, including `internal-sftp` with arguments |
| `restrict`, `no-agent-forwarding`, `no-port-forwarding`, `no-pty`, `no-user-rc`, `no-X11-forwarding` | Accepted: no terminals, forwarding or start-up files are offered |
| `agent-forwarding`, `port-forwarding`, `pty`, `user-rc`, `X11-forwarding`, `permitopen=`, `permitlisten=`, `tunnel=`, `environment=` | Ignored: they concern things that are not offered. Their values are not checked |
| `no-touch-required` | Ignored: it only relaxes a signature rule |
| `verify-required` | **Refused**: user verification cannot be checked |
| `cert-authority`, `principals=` | **Refused**: OpenSSH certificate logins are not supported |
| anything else | **Refused** |

Compared with sshd 10.2, as observed, some lines are refused here that it accepts: a stray comma among the options; a negated host name in `from=`; and `verify-required` on a key that is not a security key. The same goes for a carriage return in a quoted option value, a NUL, and a vertical tab or form feed directly after the key. The other way round, sshd refuses a first line that starts with a byte order mark, which is skipped here, and a bad value of `permitopen=` or `environment=`, which is ignored here.

This handling is for file transfer. A server that runs commands or forwards connections for the same keys has to enforce the options ignored above itself.

### Key files

```csharp
var users = new AuthorizedKeysUserProvider("/srv/keys/{user}", Storage.Memory());
```

- With `{user}` in the path there is one file per user. Only a name that is a single safe file name is put into the path. On Windows and macOS the file's name must also match in case.
- Without `{user}`, one file serves a set of users: **every key in it signs in as any of them**. Give the users as a list or a function.
- With a list of `StaticUser`, each has its own storage, permissions, quota and `enabled`; their other credentials are not used by this provider.
- The file is read at every attempt. Changes, and deleting it, take effect at once. A bad line is not used and is reported to `OnProblem` with its line number; **a key that can be read on it does not sign in by any other line of the file either**, so that a restriction that cannot be honoured is not bypassed (sshd would let a later line count; a `cert-authority` line bars nothing, and a good line that does not apply now, by `from=` or `expiry-time=`, leaves the others as they are). The other lines still count. A half-written line cannot grant more, as its options come before its key.
- A file may be at most 16 MiB.

**Permissions (`StrictModes`, on by default).** On Unix the file is not used if group or others can write it or its directory, or any directory further up that lacks the sticky bit, following symbolic links. `StrictModesStopAt` ends the search upwards. Unlike sshd, **who owns the files is not checked**, so keep them where only the server's account or the operator can create files. **On Windows nothing is checked**: restrict the files with access control lists.

## Client certificates

The TLS handshake proves the peer holds the private key. A certificate then signs a user in only if it is within its validity dates, lists client authentication (`1.3.6.1.5.5.7.3.2`) in its extended key usage, permits signing or key agreement if it restricts key usage, and is not a CA certificate. It must also match in one of these ways:

| JSON | In code | Means |
|---|---|---|
| `{ "sha256": "..." }` | `CertificateMatch.Fingerprint` | Exactly this certificate, self-signed included |
| `{ "authority": "a", "subject": "CN=alice, O=Example" }` | `CertificateMatch.Subject` | Issued under authority `a`, the same subject attributes in the same order |
| `{ "authority": "a", "dnsName": "..." }` | `CertificateMatch.DnsName` | ... with this DNS alternative name, ignoring case; no wildcards |
| `{ "authority": "a", "email": "..." }` | `CertificateMatch.EmailAddress` | ... with this e-mail alternative name; the domain ignores case |
| `{ "authority": "a", "uri": "..." }` | `CertificateMatch.UniformResourceIdentifier` | ... with this URI alternative name, exactly |

A name never counts without its authority. When the protocol gives no user name, the certificate must match exactly one user.

```json
{
  "certificateAuthorities": [
    { "name": "partners", "certificateFile": "partners-ca.pem", "revocation": "none", "revokedCertificates": [] }
  ],
  "users": [ { "name": "acme", "certificates": [ { "authority": "partners", "dnsName": "edi.acme.example" } ] } ]
}
```

The PEM file holds the self-signed root and any intermediates. Intermediates the client sends are not seen by the provider, so list them. A relative path starts at the configuration file's directory. Chains must end at that root: the system's trust store is not used and nothing is downloaded to build a chain.

To decide the user yourself, give `ClientCertificateUserProvider` an authority and a function: it sees only certificates that passed every check, and cannot return a user other than the one the peer named.

### Revocation

**Revocation is not checked by default** (`"revocation": "none"`), because private authorities often publish no status. To withdraw a certificate, remove its fingerprint match, list it in the authority's `revokedCertificates`, or disable the user. With `"online"` or `"offline"` the chain's revocation lists or OCSP are consulted and a certificate whose status cannot be established is refused; `online` fetches over the network during a login. Fingerprint matches are never checked for revocation.

### The handshake

By default `TlsSettings` only completes a handshake for certificates the system trusts. For a private authority or pinned certificates, set `ClientCertificateValidator` to accept the certificate and let the provider decide:

```csharp
ClientCertificates = ClientCertificateMode.Require,
ClientCertificateValidator = (_, _, _, _) => true,
```

Do that only where every certificate then goes to one of these providers.
