# AS2 interoperability checks

These scripts exchange messages between this library and other AS2 implementations on loopback.

- `openas2.sh` runs OpenAS2.
- `pyas2.sh` runs `pyas2_peer.py`, a small script of ours that uses the pyas2lib package.

`tools/fetch-as2-peers.sh <directory>` downloads both, along with the Java runtime OpenAS2 needs.

OpenAS2 and pyas2lib are licensed under the GPL and are not included in this repository. Nothing in the published packages
depends on them; they are only run by these checks.
