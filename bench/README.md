# Speed comparison

How fast the servers and the SFTP client are next to other .NET libraries, measured side by side on one machine.

| Group | Ours | Against | Driven by |
|---|---|---|---|
| `ftp`, `ftps` | FTP server | FubarDev.FtpServer | one small FTP client of this project |
| `webdav` | WebDAV server | FubarDev.WebDavServer on Kestrel | `HttpClient` |
| `sftp-client` | SFTP client | SSH.NET | one unprivileged OpenSSH `sshd` |
| `sftp-server` | SFTP server | OpenSSH (information only) | SSH.NET |
| `s3` | S3 server | MinIO (information only) | our S3 client |

Each group has the rows `large-upload`, `large-download`, `small-upload`, `small-download` and `list`. The other libraries
are restored from nuget.org at the versions pinned in `Directory.Packages.props` and are only run. This project is not part
of the solution and nothing of it ships.

## Running it

Needs the .NET SDK, Linux or macOS, `ssh-keygen`, an `sshd` for the SFTP groups and a `minio` program for `s3`
(`tools/fetch-s3-peers.sh`, Linux x64 only). Nothing needs root, and every server listens on loopback.

```bash
ONESSH_FEED=<folder holding the OneSsh package> bench/run.sh results ftp ftps webdav sftp-client sftp-server
MINIO=<path>/bin/minio bench/run.sh results s3
bench/run.sh results ftps -- --row list                 # one row of one group
SSHD=<path>/usr/sbin/sshd ONESSH_FEED=<folder> bench/run.sh results sftp-client -- --sshnet-async
```

Without `ONESSH_FEED` the SFTP groups are left out of the build. Each group is meant to finish within 20 minutes; a row can
be run alone. Options after `--`: `--row`, `--reps` (9), `--warmups` (2), `--large-mb` (512), `--small-count` (200),
`--list-count` (10000), `--data` (where the served files are kept; `/dev/shm` where there is one, so that the disk is not
what is measured), `--source` (recorded in the output, for the commit measured) and `--sshnet-async` (SSH.NET's
asynchronous transfer calls instead of its blocking ones).

## What is measured

- Three series take turns in a rotating order: ours, the other, and ours again, each with its own server process and its own
  copy of the files. The third shows how much two identical sides differ.
- One connection, one operation at a time. Connecting, logging in and a first small listing are not timed. Every file that
  arrives is compared with what was sent, outside the timed part.
- FTPS and HTTPS use one certificate, TLS 1.3 and one cipher suite on Linux; on macOS both sides use TLS 1.2, and the output
  lists what was negotiated. SFTP uses one cipher (aes128-gcm) for both sides.
- Each library runs with its defaults. Where the others have no equivalent of something ours does (a temporary file renamed
  on completion, limits, audit events), ours stays on, and the output says so.

## Output

For each group, or for one row, a `.json` file (machine, options, load before, during and after, every sample) and a `.md`
file with the table. Columns: median time in milliseconds with the interquartile range relative to it; our median over the
other's (below 1 is faster); the noise, which is the largest of the difference between our two series and the two spreads;
and the verdict: `slower` or `faster` only when the ratio is further from 1 than the noise. Processor time and allocations
are those of the server under test, or of the whole benchmark process for the SFTP client.

A run on a machine that is doing other work is indicative only.

## Setting up the other servers

- Both FubarDev libraries leave password checks to the application. The benchmark checks as ours do: PBKDF2 at the same
  iteration count, and over HTTP a successful login remembered for 30 seconds.
- FubarDev.WebDavServer was built for ASP.NET Core 2. To start on a later one, the XML input formatter it registers is
  replaced with the framework's own.
- FubarDev.FtpServer needs culture data, so the benchmark is built without invariant globalization.
- Its properties and locks are kept in memory, its request size limit is lifted, and Kestrel serves HTTP/1.1 only.
