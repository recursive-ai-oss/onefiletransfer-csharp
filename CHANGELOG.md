# Changelog

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Core model: users and authentication providers, permissions, quotas, path confinement, the storage contract with an in-memory target, commit-on-completion uploads with a pre-commit hook, events, audit records, limits with login back-off, typed errors and TLS settings.
- FTP and FTPS server (`FtpServer.Listen`): explicit and implicit TLS, protected data connections, passive and active mode, MLSD, resume, and uploads that are published only when they arrive complete.
