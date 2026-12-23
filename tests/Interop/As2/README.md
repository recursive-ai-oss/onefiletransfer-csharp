# AS2 interoperability checks

These scripts exchange messages between this library and other AS2 implementations on loopback.

- `openas2.sh` runs OpenAS2, and `lose_first.py`, a relay of ours that loses one answer.
- `pyas2.sh` runs `pyas2_peer.py`, a small script of ours that uses the pyas2lib package.
- `mendelson.sh` runs mendelson's community edition, over HTTP and HTTPS. mendelson keeps its partners in its own database, so
  the script sets them up through its window on a private display, inside a network namespace of its own. `PART` runs one
  part of it at a time.

`tools/fetch-as2-peers.sh <directory>` downloads OpenAS2 and pyas2lib, along with the Java runtime OpenAS2 needs;
`tools/fetch-mendelson.sh <directory>` downloads mendelson and what drives it.

OpenAS2, pyas2lib and mendelson are licensed under the GPL and are not included in this repository. Nothing in the published packages
depends on them; they are only run by these checks.
