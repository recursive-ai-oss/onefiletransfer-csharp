# FTP and FTPS client

This document describes behaviour, not an API.

## Connecting

The default is explicit FTPS on port 21: `AUTH TLS` before anything else, then `PBSZ 0` and `PROT P` (RFC 4217). Implicit FTPS (port 990) and plaintext are chosen by setting. TLS 1.2 and 1.3 only, unless the setting says otherwise.

- If the server does not accept `AUTH TLS`, connecting fails before the user name is sent. There is no fallback to plaintext.
- Bytes that arrive between the server's go-ahead and the TLS handshake are a protocol error.
- The server certificate must chain to a trusted root and be for the host name. Trusting other roots, or accepting any certificate, are separate settings.

After login the client asks for the server's features (`FEAT`), sends `OPTS UTF8 ON` where UTF-8 is advertised, and sets binary type. It never uses ASCII type, so no file is altered on the way. Names are UTF-8.

## What other clients share

The local side of a transfer is the same for every client in this library (`RecursiveAI.OneFileTransfer.Clients`): a source (stream, local file, storage target) and a sink (the same three) that is committed only once the whole file has arrived, with resume where the sink can keep a partial file; a remote entry; per-file progress; and the results of file and directory transfers. The commit rules under Downloads below are the sink's.

## Data connections

Passive mode uses `EPSV`, and `PASV` with servers that refuse it over IPv4. The connection always goes to the address of the control connection. A `PASV` reply naming another host fails the transfer, unless the setting says to ignore the named address. Active mode uses `EPRT`, falling back to `PORT`, and accepts a connection only from the server's address.

## TLS session resumption

Many servers require each data connection to resume the TLS session of the control connection. The platform's TLS stack offers resumption only by server name, so:

- **A server named by an IP address gets no resumption.** Such a server refuses the transfer with reply 522. Connect by host name, or set the certificate host name.
- The stack keeps one session for each exact spelling of a name, for the whole process: any other TLS connection to that name, an HTTPS request for one, replaces it. Each open FTP connection therefore spells the name with a different letter case, which names the same host, and never all in lower case: `ftp.example.com` is sent as `ftp.example.coM`. A name with too few letters for the number of connections loses this.
- **A refused transfer is tried again.** Where a server answers 425 or 522, the client logs in again, which makes a new session, returns to the directory it was in and repeats the transfer, three tries in all. A download or listing is only repeated if nothing of it arrived. An upload is only repeated if the source can be read again from where it began (a source that was not yet read always can), and an `APPE` only if nothing of it had been written; progress is then reported again from the start of the transfer. The data connection of every try is protected as the first was.
- Over TLS 1.3, a session ticket is used once and the next one arrives with the first thing read back, so a transfer that fails before anything came back from the server on the data connection (any failed upload, or a download cancelled right at the start) leaves no session for the next one. The client then closes the connection rather than fail later.

What the platforms did with .NET 10, the client on each:

| Client on | Resumes | Seen how |
|---|---|---|
| Linux | yes | transfers against vsftpd 3.0.5 and FileZilla Server 1.13.2, which demand it, and against a test server that demands it |
| Windows | yes | transfers against a test server that demands it, offering TLS 1.2 alone and with 1.3 |
| macOS 27 | **no** | against OpenSSL 3.4.0 `s_server`, every connection was a new session (TLS 1.2; TLS 1.3 was offered and not negotiated). A server that demands resumption refuses the client's transfers; turn the requirement off on the server |

## Listings

`MLSD` and `MLST` (RFC 3659) are used where advertised. Otherwise `LIST` is parsed, in the Unix `ls -l` form or the DOS form; any other line fails the listing, so that an unknown format never looks like an empty directory. No standard defines these forms: times in them have no zone and are read as UTC, and a date without a year is taken to be within the last twelve months.

`LIST` is sent without a path: the client changes into the directory first and back afterwards. It asks for hidden files with `LIST -a`, and repeats without the option if that is refused.

## Untrusted names

A listed name that holds a slash or a control character, or is not valid UTF-8, fails the listing. `.` and `..` are dropped. A name that goes to a storage target or a local directory must also pass the [path rules](paths.md); a recursive download checks every name in the tree before it writes anything. A name or path given to the client that holds CR, LF or NUL is refused before anything is sent.

## Downloads

| Destination | While it arrives | If it breaks |
|---|---|---|
| Storage target | an uncommitted upload; nothing is visible | discarded |
| Local path | a temporary file beside it | deleted |
| Stream | written to the stream | what arrived stays in the stream |

A file is committed only after the server reports the transfer complete and, where the server gives a size, the number of bytes matches it. A cut connection can look like the end of a file, over TLS too, so with a server that does not answer `SIZE` the reply is all there is to go on. Such a download is still delivered, and its result has `LengthNotConfirmed` set: check the length or a checksum by other means where that matters. The results of directory transfers do not say this for their files.

Keeping partial downloads is a setting, and the resuming calls always do it: a local path keeps `<path>.partial`, and a target that can suspend uploads keeps a suspended upload. Resuming sends `REST`, and what it carries on is [checked first](#resuming-a-download).

### Resuming a download

The FTP and SFTP clients record the remote file's size and modification time (`MDTM`, RFC 3659 section 3) when a partial
copy is begun: a local file in `<path>.partial.validator`, a stream or storage target for as long as the process runs. On
resume:

- Size and time as recorded: the download carries on.
- Either differs, or the record is of another remote file: it starts again from the beginning (`StartOffset` 0).
- No record that settles it (none was made, the server gives no time, or the process that held it has ended): a partial copy
  of up to `MaxResumeCheckBytes` (1 MiB) is fetched again from the beginning; a longer one is carried on and the result has
  `ContentNotCompared` set. Download without resuming where the content matters.
- A copy once carried on in that way stays unproven: every later resume of it reports the same, or fetches it again within
  the limit, until it is taken from the start. A change of size or time still starts it again.

Starting again replaces what the partial file or the stream held. A file that changes without changing its size or its
modification time, within the second that `MDTM` and SFTP report, is not detected. A record is made for an FTP download into
a stream only when the download is begun by a resuming call. The WebDAV client uses the entity tag instead
([WebDAV client](webdav-client.md)).

## Uploads

An upload replaces the file. FTP has no way to say that a transfer was abandoned or to commit one, so **a broken or cancelled upload can leave a partial file on the server.** The client resets the data connection so that a server can tell the difference. macOS can lose that reset, in which case the server learns of it from the control connection or its idle timeout. After an upload the client compares the server's size with what it sent, where the server gives one. Resuming sends what the server's file is short of, trusting that it holds the start of the source: `REST` then `STOR`
where the server lists `REST` in `FEAT`, so that the server knows which position is meant, and otherwise, or if the server
answers that it does not take `REST` for an upload, `APPE`, which names no position.

A server that answers 550 to that position, as this library's does once it has lost the cut upload, gets the whole file
instead if that loses nothing: the source can be read again, and there is no file at the path or the file is the start of
the source, which the client checks by downloading it. The result's `StartOffset` is then 0. Otherwise the call fails with
a path conflict and nothing is replaced; upload without resuming to replace the file.

### Resuming with nothing to send

When the server's file is already as long as the source, nothing is sent, and the length alone does not say that the two
are the same. The same holds for the SFTP and WebDAV clients.

- A file of up to `MaxResumeCheckBytes` (1 MiB) is downloaded and compared. If it differs the call fails with a path
  conflict and nothing is replaced.
- A larger file is not downloaded. The result has `ContentNotCompared` set, as it does when the file cannot be read (a user
  who may only upload) or the source cannot be read again. Upload without resuming where the content matters.
- A shorter file is resumed without comparing what is already there: resuming an upload trusts that it is the start of the source.

This client first appends nothing (`APPE`). A server that keeps cut uploads reports the kept length as the size, even
where every byte had arrived and only the end of the transfer was lost, and the file is not stored until the upload is
finished. A server that refuses the command has nothing to finish.

## Recursive transfers

The source tree is read first, then directories are made, then files move over several connections (4 by default; fewer if the server refuses more). Links and special files are skipped and counted. After a failure no further file is started, files under way finish, and the first error is reported.

## Cancellation, timeouts and errors

After a cancelled or failed transfer the client reads the server's reply and checks that nothing else is on its way. The connection is then either ready for the next call or closed; a closed client stays closed. Cancelling while waiting for a reply closes it.

Every wait has a limit: connecting and TLS handshake 30 s, a complete reply 60 s, a data connection that moves nothing 60 s. Replies are limited to 64 KiB, listings to 100 000 entries and 32 MiB, downloads to 16 GiB, recursion to 32 levels. All are settings.

Failures are the library's typed errors with the server's reply code. Replies 550 and 553 say only that something was not done, so the client then asks what is at the path (`MLST`, or `SIZE` and `CWD`) and reports:

| What is found | Error |
|---|---|
| something where a directory was to be made or a file renamed to | path conflict |
| a directory where a file was asked for, or a file where a directory was | path conflict |
| a directory to remove that lists entries | path conflict |
| the thing itself, otherwise | permission denied |
| nothing, for an upload or new directory whose parent is there | permission denied |
| nothing, otherwise | path not found |

A server that hides what is there from a user who may not have it answers "not found" to the question too, and so does the client; so does a connection that had to be closed after the refusal. "Permission denied" covers any other reason a server has for refusing what exists, such as a rejected upload. Reply 521 to `MKD` is a path conflict (RFC 959 appendix II). Errors of the local file system come through as the platform reports them.

## Overwriting

Uploads and downloads replace. A rename does not unless `overwrite` is asked for. FTP cannot state that condition and many servers replace on `RNTO`, so the client looks at the new path first: something made there in between, or hidden from the user, can still be replaced. With `overwrite` the server decides.
