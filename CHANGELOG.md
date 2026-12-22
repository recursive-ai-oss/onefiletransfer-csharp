# Changelog

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Core model: users and authentication providers, permissions, quotas, path confinement, the storage contract with an in-memory target, commit-on-completion uploads with a pre-commit hook, events, audit records, limits with login back-off, typed errors and TLS settings.
- Users from a JSON configuration, code or a password file that is re-read on change, with PBKDF2 password hashes, access keys and a composite provider.
- AS2 messages and receipts: signing, encryption and compression in either order, several attachments, partner profiles, signed receipts with integrity checks. Not Drummond certified.
