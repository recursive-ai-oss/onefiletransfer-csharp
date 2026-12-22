# Changelog

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Core model: users and authentication providers, permissions, quotas, path confinement, the storage contract with an in-memory target, commit-on-completion uploads with a pre-commit hook, events, audit records, limits with login back-off, typed errors and TLS settings.
- Users from a JSON configuration, code or a password file that is re-read on change, with PBKDF2 password hashes, access keys and a composite provider.
- S3 storage target (`Storage.S3`) and S3 client for AWS and compatible services: SigV4 signing and presigned URLs, multipart upload and copy, the standard credential sources, bounded retries.
- Public-key logins from `authorized_keys` files and lines, and client-certificate logins by fingerprint, by name under a named authority, or by callback.
- Local disk storage target (`Storage.Local`), one directory per user, that follows no links and commits uploads by rename.
- SFTP server and client over any pair of streams: protocol versions 3 to 6 on the server and 3 in the client, the OpenSSH extensions the storage targets can honour, pipelined transfers, and resume of interrupted uploads.
