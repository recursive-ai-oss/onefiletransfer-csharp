# Users and passwords

Three providers give the same `User`: a JSON configuration or users in code (`StaticUserProvider`), a password file (`PasswordFileUserProvider`), and your own callback (`CallbackAuthenticator`). `CompositeUserProvider` asks several in order.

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

Make a hash in code with `PasswordHash.Create(password)`, or from a shell:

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

An unknown name, a disabled user, a user without a password and a wrong password give the same answer. Each password check also does the same amount of hashing: as much as the costliest hash among the provider's users needs, for each hash function in use. Hashes made at different times therefore do not show which names exist.

A composite provider goes on to the next provider after a refusal. To disable a user, disable them in every provider that knows them.

## Fields

| JSON | Password file | Meaning | Default |
|---|---|---|---|
| `name` | before the first `:` | 1 to 256 characters; no control characters, `:`, `{`, `}`, or space at either end. Compared exactly | required |
| `passwordHash` | first word after `:`, or `*` | The hash | no password login |
| `accessKeys` | `key=ID:SECRET`, repeatable | Access key pairs. Visible ASCII, up to 256 characters; an id has no `/ , : =` | none |
| `storage` | `storage=NAME` | A storage target's name | `default` |
| `directory` | `directory=PATH` | A directory inside the one the target gives the user; `{user}` stands for the name | none |
| `permissions` | `permissions=a,b` | `read`, `write`, `delete`, `list`, `mkdir`, `all`, `none` | all |
| `quotaBytes` | `quota=BYTES` | Quota | none |
| `enabled` | `enabled=false` | `false` refuses every login, by password or key | `true` |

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

Sessions already open keep the `User` they logged in with.
