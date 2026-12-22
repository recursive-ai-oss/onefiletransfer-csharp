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
| Failures forgotten after | 15 min without another |
| User name length | 256 |
| File size | 16 GiB |
| Listing page / entries per enumeration, recursive delete or copy | 1000 / 100 000 |
| Pending multipart and suspended uploads per user | 1000 |
| Parts per upload | 10 000 |
| Quota recount interval | 10 min |
| Command line / request headers / request document | 8 KiB / 32 KiB / 1 MiB |
| HTTP header and trailer fields / time for the header | 100 / 30 s |
| HTTP request body, slowest rate / grace period | 240 bytes per second / 30 s |
| HTTP unread request body dropped to keep a connection | 1 MiB |
| Time to log in / idle time | 1 min / 5 min |
| Memory target capacity | 256 MiB |

A desktop client may open a new connection for most of its requests and leave the old ones open; the Windows WebDAV client
does. So when an HTTP server reaches a connection limit, it closes the connection from the same address that has waited
longest for its next request, and takes the new one. A connection in the middle of a request, or one that has not made its
first, is not closed; if no other can be, the new one is refused.

## Login back-off

After the free failures, each further one doubles the wait. While waiting, attempts are refused without the credential being checked. Once an address has a failure, attempts still in progress count against the free ones, so parallel connections gain no extra guesses. A successful login does not clear the count. Over SFTP, the public keys a connection offers in vain count together as one failure, and not at all if it then logs in. An IPv6 /64 counts as one address. The per-name figure slows guessing spread over many addresses; its wait is kept short because anyone can trigger it.
