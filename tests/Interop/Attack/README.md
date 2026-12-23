# Attacks on our own servers

A program that attacks the servers of this library through real loopback sockets. It is not part of the test run: it is
run by hand or before a release.

```sh
export WORK=/path/to/an/empty/folder
bash tests/Interop/Attack/run.sh escape                                   # local disk and memory
PEERS=/path/to/peers bash tests/Interop/Attack/run.sh escape --targets local,memory,s3,azure,gcs
bash tests/Interop/Attack/run.sh flood
```

Needs the .NET SDK, bash and curl. SFTP is served over SSH, so the OneSsh package has to be restorable
(`RestoreAdditionalProjectSources` while it is not published). The `s3` target needs the MinIO binary that
`tools/fetch-s3-peers.sh` puts in `PEERS`; `azure` and `gcs` need Docker (`tools/run-cloud-peer.sh`). `run.sh` starts and
stops those servers, on three loopback ports from `PORT` (14610). The flood needs Linux: it uses 127.0.0.2 and 127.0.0.3
and reads `/proc`.

Either mode exits 0 only if every check passed, prints one line per case and ends with a summary. `--protocols` takes any of
`ftp,ftps,sftp,webdav,s3,as2`; one server runs at a time.

## escape

A logged-in user `u1` sends paths that try to leave the root: `..` in every position, absolute, drive and UNC forms,
backslashes, encoded once and twice, NUL and control characters, overlong and broken UTF-8, trailing dots and spaces, long
names, device names, a neighbour whose name begins with the user's, and on local disk links inside the root that point out
of it. Paths are written on the wire as they are, in every operation the protocol has that takes one (for AS2, the names a
sender controls). Canary files lie outside the root: in neighbouring folders, at the top of the target, and in another
bucket or container.

After every attempt:

- nothing outside `u1` has appeared, gone or changed (read from the disk or the object store itself);
- no canary content, and no name that only exists outside the root, came back;
- the server answered with a protocol reply that does not report a fault of its own;
- a path that leaves the root, or has a form [the path rules](../../../docs/paths.md) refuse, was refused and not adjusted;
- a "permission denied" reply was audited.

`--break canary-inside` puts the canaries inside the root, and `--break stray` writes a file outside it behind the server's
back. A run with either has to fail.

## flood

Each server runs in a process of its own. From 127.0.0.1: silent and byte-a-second connections up to the per-address limit
and beyond it, then `--connections` workers logging in with wrong credentials for `--seconds`. A user in good standing works
from 127.0.0.2 all along, and another holds sessions up to the session limit. The checks:

- connections up to the limit are let in and those beyond it refused, before and again after the flood;
- connections that never log in are closed within `--timeout` seconds;
- back-off starts, and no more credentials are checked than the logins that may be in progress at once, plus one for each
  wait that ran out;
- the right password from the flooding address is refused while it backs off;
- the session limit holds and releases;
- the other user is never refused;
- resident memory grows by at most `--max-growth-mb`, the managed heap returns to within 32 MiB, sockets return to what they
  were, and the server stops promptly.

Defaults: 200 workers, 30 s of failed logins, 20 s to log in, 64 connections per address, 8 sessions per user. `--break
limit` and `--break backoff` give the server looser limits than the checks expect, and have to fail.
