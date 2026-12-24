# Limits

All limits are on by default and set in one place, shared by the protocol servers that use it.

| Limit | Default |
|---|---|
| Connections, all / per address | 1024 / 64 |
| Sessions per user | 64 |
| Open transfers per session | 64 |
| Failed logins before waiting, per address / per user name | 5 / 50 |
| Logins in progress per address | 16 |
| Back-off, first / longest per address / longest per name | 1 s / 15 min / 1 min |
| Failures forgotten after | 15 min without another, counted from the end of a back-off |
| User name length | 256 |
| File size | 16 GiB |
| Listing page / entries per enumeration, recursive delete or copy | 1000 / 100 000 |
| Pending multipart and suspended uploads per user | 100 |
| Parts per upload | 10 000 |
| Quota recount interval | 10 min |
| Command line / request headers / request document | 8 KiB / 32 KiB / 1 MiB |
| HTTP header and trailer fields / time for the header | 100 / 30 s |
| HTTP request body, slowest rate / grace period | 240 bytes per second / 30 s |
| HTTP unread request body dropped to keep a connection | 1 MiB |
| HTTP response, slowest rate / grace period | 240 bytes per second / 30 s |
| Failed TLS handshakes recorded per minute, one per address | 20 |
| Time to log in / idle time | 1 min / 5 min |
| Memory target capacity, each entry counting 300 bytes and its name besides its content | 256 MiB |
| Upload buffers of one cloud storage client, all users together (`MaxBufferedUploadBytes` of its settings) | 1 GiB |
| WebDAV: locks on one resource / lock owner / property names of one request / locks written into one reply | 16 / 1024 characters / 4096 characters / 256 Mi characters ([WebDAV](webdav-server.md#what-a-reply-can-cost)) |
| S3 request XML: size / elements | 4 MiB / 100 000 |
| Password checks running at once | one per processor core |
| AS2: incoming message / held unverified, all and per address / time to arrive | 720 MiB / 2 GiB and 1.5 GiB / 1 h ([AS2](as2.md)) |

A desktop client may open a new connection for most of its requests and leave the old ones open; the Windows WebDAV client
does. So when an HTTP server reaches a connection limit, it closes the connection from the same address that has waited
longest for its next request, and takes the new one. A connection in the middle of a request, or one that has not made its
first, is not closed; if no other can be, the new one is refused.

A time to wait (the login, idle, header and grace limits, and the timeouts of server and client settings) is at most 24 days or `Timeout.InfiniteTimeSpan`; a back-off, the memory of failures, and the longest WebDAV lock are at most 365 days. Longer is refused with `ArgumentOutOfRangeException` where it is set.

A length a client declares for an upload (`Content-Length`, or the fields S3 and the macOS WebDAV client use) is refused before anything is read when it is over the file size limit or more than the quota has room for: WebDAV 413 or 507, S3 `EntityTooLarge` or `QuotaExceeded`. Below that it only sizes the parts of a cloud upload, which stay at their usual size for any length the default file size limit allows.

## Stored data

There is no quota unless one is set (`QuotaBytes` on the user), so storage is bounded only per file (16 GiB) and by what is
unfinished: a user's pending uploads can hold 100 x 16 GiB = 1.6 TiB, and each open upload a file more. Set a quota where
that matters. 100 is well above what the common S3 clients keep open while copying a folder of hundreds of large files.

## Password checks

A password check is deliberately slow (PBKDF2). At most one per processor core runs at a time, over all servers of the
process. Further logins wait their turn, addresses taking turns, so an address that floods delays itself and not the
others; a login that gets no turn within the time to log in is told the server is busy and counts against nobody. The
bound covers the built-in providers and ASP.NET Core Identity (which has a line of its own). A provider of your own is not
held back.

## Login back-off

After the free failures, each further one doubles the wait. While waiting, attempts are refused without the credential being checked. Once an address has a failure, attempts still in progress count against the free ones, so parallel connections gain no extra guesses. A successful login does not clear the count. The count is forgotten only after the quiet time, which starts when the last back-off ends: the first failure after a long back-off leads straight to another. Over SFTP, the public keys a connection offers in vain count together as one failure, and not at all if it then logs in. An IPv6 /64 counts as one address. Spellings of a user name that differ only in letter case or in Unicode composition count as one name, since a user store may read them as one user. The per-name figure slows guessing spread over many addresses; its wait is kept short because anyone can trigger it.

## Logins in progress

Only so many logins from one address are in progress at once (fewer once it has failures, as above). One more, with no back-off in force, **waits for a place** and is not a failure: an office behind one address, or a tool that sends many requests at once, is slowed by a slow user store and not turned away. Waiters are let in as places come free, in the order they came; a failure that starts a back-off refuses them like anyone else. The wait lasts up to the time to log in, less what the connection has already used of it and a little for the answer, and ends when the server sees the client close the connection (over ASP.NET Core, when the request is aborted) or stops. A login answered from the HTTP servers' credential cache waits the same way. Waiting is bounded by the connection limits: no more wait from one address than `MaxConnectionsPerAddress`, nor altogether than `MaxConnections`.

When no place comes free, or there is no room to wait, the client is told that the server is busy: S3 `503 SlowDown`, the other HTTP logins 503 with `Retry-After` (AS2 as well), FTP `421`. SSH has no such answer, so over SFTP the login is refused. The audit record is a denied login with a detail beginning `server busy`, nothing counts towards back-off, and code of your own gets a `LimitExceededException` whose `ErrorCode` is `ServerBusy`.

## Upload buffers

Uploads to S3, Azure Blob and Google Cloud Storage are sent in parts held in memory. All uploads through one client share one budget, `MaxBufferedUploadBytes` on the client's settings; room is taken 128 KiB at a time as the bytes arrive, so a length that is only announced, by a part of a multipart upload or by the expected size of a file, takes none. A part that is being filled or sent keeps what it holds, also while its upload stands still. One user's uploads get at most half of the budget. When there is no room, an upload waits its turn for up to the retry settings' `AttemptTimeout` (5 minutes) and then fails as busy. So that parts filling side by side cannot use up the budget with none of them whole, a part gets more only if afterwards there is still an order in which every part can be filled and sent; near the limit, some wait while others are finished. The Google client holds a second copy of what it sends in a single request.

## Sessions and pending uploads

Each HTTP request in progress is one session of its user, and so is each FTP or SFTP login. One more than `MaxSessionsPerUser` is refused at once, and the client is told to try again: S3 `503 SlowDown`, WebDAV and AS2 503, all with `Retry-After`, and FTP `421`. Over SFTP the login is refused. It is not a failed login and nothing counts towards back-off. The audit record is a denied login with the detail `too many sessions`, and code of your own gets a `LimitExceededException` whose `ErrorCode` is `TooManySessions`.

An HTTP request does not wait for a session to come free: a session lasts as long as its request, so there is no telling how long the wait would be, and S3 tools send a request again after a 503. A tool that runs far more requests at once than a user may have can still use up its retries; lower its concurrency or raise the limit.

A multipart upload begun when the user already has `MaxPendingUploadsPerUser` pending gets `503 SlowDown` too (`ErrorCode` `TooManyPendingUploads`). A place comes free when an upload is completed or aborted. One that a client abandons goes on counting until it is aborted, or the server restarts.

## HTTP response rate

A response has to be taken at 240 bytes per second or better once 30 seconds of waiting are used up, or the connection is reset. These are the figures used for request bodies, and the rate is also the documented default of ASP.NET Core's Kestrel for responses: far below any link a person would use (a 56 kbit/s modem carries about 7 kB a second), so it only removes peers that are not really receiving. Only time spent waiting for the peer counts, over the whole connection, and bytes the operating system has accepted into its buffers count as taken. So a fast start earns time, and with large buffers a peer that stops reading altogether is usually closed by the idle timeout (5 minutes for one write) before the rate runs out. Raise `MinResponseBytesPerSecond` to be stricter. Hosting on Kestrel uses Kestrel's limits instead.
