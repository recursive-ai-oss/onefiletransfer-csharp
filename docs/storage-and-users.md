# Storage and users

This document describes behaviour, not an API. Every protocol package goes through the same model, so these rules hold on all of them.

## Users

A user is a name, a storage location that is the user's root, a set of permissions and an optional quota. The permissions and quota are read once, at login.

Permissions:

| Permission | Allows |
|---|---|
| Read | downloading; reading file details |
| Write | uploading, overwriting, appending, multipart uploads, setting modification times |
| Delete | deleting files and directories |
| List | listing directories; reading file details |
| CreateDirectory | creating directories |

Rename needs Write and Delete. Copy needs Read and Write, plus CreateDirectory for a directory. Any permission at all allows entering a directory and asking for the space used. A permission is checked before the storage is touched, so a refusal does not reveal whether a name exists. A user created without saying otherwise has all permissions inside the root.

## Authentication

Nothing is reachable without an authentication provider. A provider receives a password, an SSH public key whose possession the protocol has already verified, or a TLS client certificate, and returns a user or nothing. Schemes that sign requests (SigV4) look up an access key, which returns the secret and the user; the protocol verifies the signature and reports the verdict. An access-key login that ends without a verdict counts as a failure. The built-in providers, password hashes, keys, certificates and file formats are in [Users, passwords, keys and certificates](users-and-passwords.md).

## Storage targets

A target is a tree of files. Paths given to it are relative to its own root, already normalised and checked. A user's root is a directory inside a target, usually produced by a template such as `{user}`. A template accepts only a user name that is a single safe path name. Targets given without a template default to one directory per user; sharing one root has to be asked for.

A target stores and streams files; no operation needs a whole file in memory. It may also:

- keep interrupted uploads for resuming (one per path);
- take multipart uploads, numbered parts in any order, assembled at completion;
- set modification times.

## Directories over flat keys

For object stores, a directory exists while some key lies under it. Creating a directory writes an empty object whose key ends in `/`, so it survives being empty; a directory that was never created disappears with its last file. A file takes precedence over a directory of the same name, and the library refuses to create such a pair, but cannot prevent two concurrent writers from doing so. Keys that are not valid paths are left out of listings. Renaming is copy then delete: a failure part way can leave both copies, never neither.

Listings are ordered by the UTF-8 bytes of the path, a directory counting with a trailing slash, and are returned in pages. A recursive listing returns every file, and those directories the target records.

## Quota

A quota bounds the bytes of the files under the user's root. Usage is counted by listing them, then follows each change made through the library; it is counted again when older than the recount interval, so changes made by other means show up then. Users whose roots are the same directory share one usage figure.

While an upload is arriving it reserves the room by which it grows its destination, and is cut off as soon as that room runs out. Multipart parts and suspended uploads hold reservations too. The quota is checked again, exactly, when the upload is committed.
