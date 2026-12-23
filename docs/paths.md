# Path resolution and confinement

Every path a peer sends is resolved to a normalised virtual path before anything else happens. The virtual root `/` is the user's root; there is no way to name anything outside it. A refused path is a permission error and is audited. It is never adjusted into an acceptable one.

## Two forms

- **Paths** (FTP, SFTP, URL paths): resolved against a working directory. A leading `/` starts at the user's root, so `/etc/passwd` means the file of that name under the user's root. `.`, repeated slashes and a trailing slash are dropped. `..` removes one name and is refused when none is left.
- **Literal names** (object keys, file names carried in messages): must be relative. A leading `/`, `.`, `..`, an empty name inside the path and the empty string are refused. One trailing slash is allowed.

## Refused in both

- NUL and every other control character
- backslash
- a leading `//` (UNC form)
- a colon (drive letters, NTFS alternate data streams)
- Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9`, the superscript-digit forms, `CONIN$`, `CONOUT$`, `CLOCK$`), with or without an extension
- names ending in `.` or a space
- unpaired surrogates
- names over 255 and paths over 4096 UTF-8 bytes

The Windows rules apply on every platform and target, so that a name accepted by one is safe on all of them. The reserved names and trailing-character rule follow Microsoft, "Naming Files, Paths, and Namespaces".

## Encodings

Protocols decode once, with strict UTF-8, before resolving: a percent-encoded `..` or separator in a URL is decoded and then subject to the rules above, and overlong or invalid UTF-8 is a protocol error, not a replacement character. A sequence decoded once is not decoded again.

## Targets with links

A target whose backend has symbolic links must refuse anything that would lead outside its root. A request that only rewrites or checks a name without looking it up (SFTP `realpath`, `expand-path` and `statvfs`) does not notice a link in it and answers without reading anything through it.

## Names and paths the file system cannot hold

The local target takes its length limits from the file system: a name of more than 255 characters or bytes is too long everywhere, and macOS limits a whole path, the root directory included, to 1024 bytes. Such a path is refused as a permission error (`PermissionDeniedException`; 550 over FTP, 403 over WebDAV), and no file is stored under it. An upload's temporary file has a name of its own, so a short name in a directory close to the limit can be refused although the finished path would fit. Directories made on the way to a refused path may stay, empty.
