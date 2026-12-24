using System.Buffers;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Ftp.Server;

internal sealed partial class FtpServerConnection
{
    private const int TransferBufferBytes = 64 * 1024;

    private async Task ExecuteAfterLoginAsync(string verb, string argument, TransferSession session)
    {
        if (await ExecuteAnytimeAsync(verb, argument).ConfigureAwait(false))
        {
            return;
        }

        // A client that stops reading at the length SIZE gave asks right before RETR. After a transfer or a listing it has
        // moved on: it asked about its upload, say, and a later download is read to its end.
        if (verb is "STOR" or "APPE" or "STOU" or "LIST" or "NLST" or "MLSD")
        {
            _shortSize = null;
        }

        switch (verb)
        {
            case "USER" or "PASS" or "AUTH" or "HOST":
                await ReplyAsync(503, "Already logged in.").ConfigureAwait(false);
                break;
            case "ACCT" or "ALLO":
                await ReplyAsync(202, "Not needed here.").ConfigureAwait(false);
                break;

            // Bytes are stored and sent as they are: no line-ending conversion in ASCII type.
            case "TYPE":
                await ParameterAsync(argument.ToUpperInvariant() is "A" or "A N" or "I" or "L 8").ConfigureAwait(false);
                break;
            case "STRU":
                await ParameterAsync(argument.Equals("F", StringComparison.OrdinalIgnoreCase)).ConfigureAwait(false);
                break;
            case "MODE":
                await ParameterAsync(argument.Equals("S", StringComparison.OrdinalIgnoreCase)).ConfigureAwait(false);
                break;

            case "PWD" or "XPWD":
                await ReplyAsync(257, $"{Quote(_directory)} is the current directory.").ConfigureAwait(false);
                break;
            case "CWD" or "XCWD":
                await ChangeDirectoryAsync(session, argument).ConfigureAwait(false);
                break;
            case "CDUP" or "XCUP":
                await ChangeDirectoryAsync(session, "..").ConfigureAwait(false);
                break;
            case "MKD" or "XMKD":
                {
                    VirtualPath path = Resolve(session, argument);
                    await session.CreateDirectoryAsync(path, _abort).ConfigureAwait(false);
                    await ReplyAsync(257, $"{Quote(path)} created.").ConfigureAwait(false);
                    break;
                }

            case "RMD" or "XRMD":
                await session.DeleteDirectoryAsync(Resolve(session, argument), recursive: false, _abort).ConfigureAwait(false);
                await ReplyAsync(250, "Directory removed.").ConfigureAwait(false);
                break;
            case "DELE":
                await DeleteAsync(session, Resolve(session, argument)).ConfigureAwait(false);
                await ReplyAsync(250, "File deleted.").ConfigureAwait(false);
                break;
            case "RNFR":
                await RenameFromAsync(session, argument).ConfigureAwait(false);
                break;
            case "RNTO":
                if (_renameFrom is not { } source)
                {
                    await ReplyAsync(503, "Send RNFR first.").ConfigureAwait(false);
                    break;
                }

                _renameFrom = null;

                // Replaces an existing file, as rename does on the systems FTP came from. That needs Delete, which rename requires.
                await session.RenameAsync(source, Resolve(session, argument), overwrite: true, _abort).ConfigureAwait(false);
                await ReplyAsync(250, "Renamed.").ConfigureAwait(false);
                break;

            case "SIZE":
                await SizeAsync(session, argument).ConfigureAwait(false);
                break;
            case "MDTM":
                await ModificationTimeAsync(session, argument).ConfigureAwait(false);
                break;
            case "MFMT":
                await SetModificationTimeAsync(session, argument).ConfigureAwait(false);
                break;
            case "MLST":
                await MachineStatAsync(session, argument).ConfigureAwait(false);
                break;
            case "STAT":
                await StatusAsync(session, argument).ConfigureAwait(false);
                break;

            case "PASV":
                await PassiveAsync().ConfigureAwait(false);
                break;
            case "EPSV":
                await ExtendedPassiveAsync(argument).ConfigureAwait(false);
                break;
            case "PORT":
                await PortAsync(argument).ConfigureAwait(false);
                break;
            case "EPRT":
                await ExtendedPortAsync(argument).ConfigureAwait(false);
                break;

            case "REST":
                if (long.TryParse(argument, NumberStyles.None, CultureInfo.InvariantCulture, out long offset))
                {
                    _restart = offset;
                    await ReplyAsync(350, "Restart position accepted; send the transfer command.").ConfigureAwait(false);
                }
                else
                {
                    await ReplyAsync(501, "Not a byte position.").ConfigureAwait(false);
                }

                break;
            case "ABOR":
                // RFC 959: nothing is in progress when this is read here.
                _data?.Dispose();
                _data = null;
                await ReplyAsync(226, "Nothing to abort.").ConfigureAwait(false);
                break;

            case "RETR":
                await RetrieveAsync(session, argument).ConfigureAwait(false);
                break;
            case "STOR":
                await StoreAsync(session, Resolve(session, argument), append: false, unique: false).ConfigureAwait(false);
                break;
            case "APPE":
                await StoreAsync(session, Resolve(session, argument), append: true, unique: false).ConfigureAwait(false);
                break;
            case "STOU":
                string name = "upload-" + RandomNumberGenerator.GetHexString(16, lowercase: true);
                _restart = 0;
                await StoreAsync(session, session.Resolve(_directory, name), append: false, unique: true).ConfigureAwait(false);
                break;
            case "LIST" or "NLST" or "MLSD":
                await ListAsync(session, verb, argument).ConfigureAwait(false);
                break;

            default:
                await ReplyAsync(verb.Length == 0 ? 500 : 502, "Command not supported.").ConfigureAwait(false);
                break;
        }
    }

    private ValueTask ParameterAsync(bool supported) => supported ? ReplyAsync(200, "OK.") : ReplyAsync(504, "Not supported.");

    private VirtualPath Resolve(TransferSession session, string argument) =>
        argument.Length > 0 ? session.Resolve(_directory, argument) : throw new PathNotFoundException();

    // RFC 959 appendix II: the name is quoted, and a quote in it doubled.
    private static string Quote(VirtualPath path) => "\"" + path.Value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    private async Task ChangeDirectoryAsync(TransferSession session, string argument)
    {
        VirtualPath path = Resolve(session, argument);
        if (!await session.DirectoryExistsAsync(path, _abort).ConfigureAwait(false))
        {
            throw new PathNotFoundException();
        }

        _directory = path;
        await ReplyAsync(250, "Directory changed.").ConfigureAwait(false);
    }

    private async Task RenameFromAsync(TransferSession session, string argument)
    {
        VirtualPath path = Resolve(session, argument);

        // Say now that the source is missing, to a user who may know it. RNTO checks everything again.
        if ((session.User.Permissions & (Permissions.Read | Permissions.List)) != 0
            && await session.StatAsync(path, _abort).ConfigureAwait(false) is null)
        {
            throw new PathNotFoundException();
        }

        _renameFrom = path;
        await ReplyAsync(350, "Ready for RNTO.").ConfigureAwait(false);
    }

    private async Task DeleteAsync(TransferSession session, VirtualPath path)
    {
        try
        {
            await session.DeleteFileAsync(path, _abort).ConfigureAwait(false);
        }
        catch (PathNotFoundException) when (session.SupportsResume)
        {
            // A new file that exists only as a kept upload is listed, so deleting it has to work.
            if (!await session.DiscardResumableUploadAsync(path, _abort).ConfigureAwait(false))
            {
                throw;
            }
        }
    }

    // A client such as FileZilla decides where to resume from the listing, so listings show a kept upload's length (and no time)
    // to the users who could resume it. The committed file, if any, stays what a download gets.
    private static async ValueTask<IReadOnlyDictionary<string, long>?> PendingAsync(
        TransferSession session, VirtualPath directory, CancellationToken cancellationToken) =>
        session.SupportsResume && session.User.Permissions.HasFlag(Permissions.Write)
            ? await session.GetPendingResumesAsync(directory, cancellationToken).ConfigureAwait(false)
            : null;

    private static FileEntry Kept(VirtualPath path, long length) => new(path, FileEntryKind.File, length, null);

    private async Task SizeAsync(TransferSession session, string argument)
    {
        VirtualPath path = Resolve(session, argument);
        // A user who may only upload can still ask how far a kept upload got.
        bool canSee = (session.User.Permissions & (Permissions.Read | Permissions.List)) != 0;
        bool canResume = session.SupportsResume && session.User.Permissions.HasFlag(Permissions.Write);
        FileEntry? entry = canSee || !canResume ? await session.StatAsync(path, _abort).ConfigureAwait(false) : null;

        // While an upload is waiting to be resumed, the client needs its length, not the older file's, to carry on correctly.
        long? length = canResume && entry is not { IsDirectory: true }
            ? await session.GetResumeLengthAsync(path, _abort).ConfigureAwait(false)
            : null;
        length ??= entry is { IsDirectory: false } file ? file.Length : null;
        if (length is not { } size)
        {
            throw new PathNotFoundException();
        }

        // Remembered for RETR: a client may believe this is how much there is to download.
        _shortSize = entry is { } committed && size < committed.Length ? path : null;

        await ReplyAsync(213, size.ToString(CultureInfo.InvariantCulture)).ConfigureAwait(false);
    }

    private async Task ModificationTimeAsync(TransferSession session, string argument)
    {
        FileEntry? entry = await session.StatAsync(Resolve(session, argument), _abort).ConfigureAwait(false);
        if (entry is not { LastModified: { } modified })
        {
            throw new PathNotFoundException();
        }

        await ReplyAsync(213, modified.ToUniversalTime().ToString(FtpWire.TimeFormat, CultureInfo.InvariantCulture)).ConfigureAwait(false);
    }

    // draft-somers-ftp-mfxx section 3.
    private async Task SetModificationTimeAsync(TransferSession session, string argument)
    {
        int space = argument.IndexOf(' ', StringComparison.Ordinal);
        if (space < 0 || !DateTimeOffset.TryParseExact(
            argument[..space],
            [FtpWire.TimeFormat, FtpWire.TimeFormat + ".FFFFFFF"],
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out DateTimeOffset time))
        {
            await ReplyAsync(501, "Use MFMT YYYYMMDDHHMMSS path.").ConfigureAwait(false);
            return;
        }

        VirtualPath path = Resolve(session, argument[(space + 1)..]);
        await session.SetLastModifiedAsync(path, time, _abort).ConfigureAwait(false);
        await ReplyAsync(213, $"Modify={time.ToString(FtpWire.TimeFormat, CultureInfo.InvariantCulture)}; {path}").ConfigureAwait(false);
    }

    private async Task MachineStatAsync(TransferSession session, string argument)
    {
        VirtualPath path = session.Resolve(_directory, argument);
        FileEntry? entry = await session.StatAsync(path, _abort).ConfigureAwait(false);
        if (!path.IsRoot && entry is not { IsDirectory: true }
            && await PendingAsync(session, path.Parent, _abort).ConfigureAwait(false) is { } pending && pending.TryGetValue(path.Name, out long length))
        {
            entry = Kept(path, length);
        }

        if (entry is null)
        {
            throw new PathNotFoundException();
        }

        await ReplyAsync(250, "Listing", [ListingFormat.Machine(entry, path.Value, _facts, session.User.Permissions)], "End").ConfigureAwait(false);
    }

    private const int MaxStatusEntries = 10_000;

    private async Task StatusAsync(TransferSession session, string argument)
    {
        if (argument.Length == 0)
        {
            await ReplyAsync(211, _tls is null ? "Logged in, without TLS." : "Logged in, with TLS.").ConfigureAwait(false);
            return;
        }

        VirtualPath path = session.Resolve(_directory, StripListOptions(argument));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        List<string> lines = [];
        await foreach (FileEntry entry in session.EnumerateAsync(path, recursive: false, _abort).ConfigureAwait(false))
        {
            // The reply is one piece in memory until the client has taken it, which LIST and MLSD are not.
            if (lines.Count == MaxStatusEntries)
            {
                await ReplyAsync(552, "Too many entries for STAT; use MLSD or LIST.").ConfigureAwait(false);
                return;
            }

            lines.Add(ListingFormat.List(entry, entry.Name, now));
        }

        await ReplyAsync(213, "Status follows:", lines, "End").ConfigureAwait(false);
    }

    // Clients pass ls options such as -a or -la; they are not names.
    private static string StripListOptions(string argument)
    {
        while (argument.StartsWith('-'))
        {
            int space = argument.IndexOf(' ', StringComparison.Ordinal);
            argument = space < 0 ? "" : argument[(space + 1)..];
        }

        return argument;
    }

    private async Task PassiveAsync()
    {
        if (_extendedPassiveOnly)
        {
            await ReplyAsync(501, "Only EPSV after EPSV ALL.").ConfigureAwait(false);
            return;
        }

        if (_localAddress.AddressFamily != AddressFamily.InterNetwork)
        {
            await ReplyAsync(425, "PASV works over IPv4 only; use EPSV.").ConfigureAwait(false);
            return;
        }

        if (!TryListen(out DataChannel? channel))
        {
            await ReplyAsync(425, "No data port is free.").ConfigureAwait(false);
            return;
        }

        byte[] address = (_settings.PublicAddress ?? _localAddress).GetAddressBytes();
        int port = channel!.Port;
        await ReplyAsync(227, string.Create(
            CultureInfo.InvariantCulture,
            $"Entering Passive Mode ({address[0]},{address[1]},{address[2]},{address[3]},{port >> 8},{port & 0xFF}).")).ConfigureAwait(false);
    }

    private async Task ExtendedPassiveAsync(string argument)
    {
        if (argument.Equals("ALL", StringComparison.OrdinalIgnoreCase))
        {
            _extendedPassiveOnly = true;
            await ReplyAsync(200, "Only EPSV from now on.").ConfigureAwait(false);
            return;
        }

        string family = _localAddress.AddressFamily == AddressFamily.InterNetwork ? "1" : "2";
        if (argument.Length > 0 && argument != family)
        {
            await ReplyAsync(522, $"Network protocol not supported, use ({family}).").ConfigureAwait(false);
            return;
        }

        if (!TryListen(out DataChannel? channel))
        {
            await ReplyAsync(425, "No data port is free.").ConfigureAwait(false);
            return;
        }

        await ReplyAsync(229, string.Create(CultureInfo.InvariantCulture, $"Entering Extended Passive Mode (|||{channel!.Port}|)")).ConfigureAwait(false);
    }

    private bool TryListen(out DataChannel? channel)
    {
        _data?.Dispose();
        _data = null;
        try
        {
            _data = DataChannel.Passive(_localAddress, _peerAddress, _settings.PassivePorts);
        }
        catch (SocketException)
        {
            // Every port of the range is taken.
        }

        channel = _data;
        return channel is not null;
    }

    private async Task PortAsync(string argument)
    {
        string[] parts = argument.Split(',');
        byte[] numbers = new byte[6];
        bool valid = parts.Length == numbers.Length;
        for (int i = 0; valid && i < numbers.Length; i++)
        {
            valid = byte.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i]);
        }

        await ActiveAsync(valid ? new IPEndPoint(new IPAddress(numbers.AsSpan(0, 4)), (numbers[4] << 8) | numbers[5]) : null).ConfigureAwait(false);
    }

    // RFC 2428 section 2: <d>net-prt<d>net-addr<d>tcp-port<d>.
    private async Task ExtendedPortAsync(string argument)
    {
        IPEndPoint? target = null;
        string[] parts = argument.Length > 0 ? argument.Split(argument[0]) : [];
        if (parts.Length == 5 && parts[4].Length == 0)
        {
            if (parts[1] is not ("1" or "2"))
            {
                await ReplyAsync(522, "Network protocol not supported, use (1,2).").ConfigureAwait(false);
                return;
            }

            AddressFamily family = parts[1] == "1" ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
            if (IPAddress.TryParse(parts[2], out IPAddress? address) && address.AddressFamily == family
                && ushort.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out ushort port))
            {
                target = new IPEndPoint(address, port);
            }
        }

        await ActiveAsync(target).ConfigureAwait(false);
    }

    private async Task ActiveAsync(IPEndPoint? target)
    {
        _data?.Dispose();
        _data = null;
        if (_extendedPassiveOnly)
        {
            await ReplyAsync(501, "Only EPSV after EPSV ALL.").ConfigureAwait(false);
        }
        else if (!_settings.AllowActiveMode)
        {
            await ReplyAsync(502, "Active mode is off; use EPSV or PASV.").ConfigureAwait(false);
        }
        else if (target is null)
        {
            await ReplyAsync(501, "Not an address and port.").ConfigureAwait(false);
        }
        else if (!FtpWire.Unmap(target.Address).Equals(_peerAddress) || target.Port < 1024)
        {
            // RFC 2577 section 3: never connect to a third party or to a service port.
            _host.ReportRefusal(
                new TransferConnection(Protocol, _remote, _tls is not null),
                AuditAction.Connect,
                _session?.User.Name,
                FtpWire.Unmap(target.Address).Equals(_peerAddress)
                    ? "active mode to a privileged port refused"
                    : "active mode to another address refused");
            await ReplyAsync(504, "Refused: the data connection must go to your own address and a port of 1024 or above.").ConfigureAwait(false);
        }
        else
        {
            _data = DataChannel.Active(_localAddress, _peerAddress, target.Port);
            await ReplyAsync(200, "OK.").ConfigureAwait(false);
        }
    }

    /// <summary>Takes the prepared data connection, or replies why there can be none and returns null.</summary>
    private async ValueTask<DataChannel?> TakeDataChannelAsync()
    {
        // RFC 4217 section 9: 521 when the protection level does not allow the transfer.
        if (_tls is not null && !_protected && !_settings.AllowClearDataConnections)
        {
            await ReplyAsync(521, "Data connections must be protected; send PBSZ 0 and PROT P.").ConfigureAwait(false);
            return null;
        }

        if (_data is not { } channel)
        {
            await ReplyAsync(425, "Send EPSV, PASV, PORT or EPRT first.").ConfigureAwait(false);
            return null;
        }

        _data = null;
        return channel;
    }

    /// <summary>
    /// Runs a transfer while still listening to the control connection for <c>ABOR</c>, <c>STAT</c> and the connection's end.
    /// Any other command waits until the transfer is over. The work reports its outcome as the reply and does not throw.
    /// </summary>
    private async Task TransferAsync(Func<CancellationToken, Task<Reply>> work)
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(_abort);
        Task<Reply> transfer = Task.Run(() => work(cancellation.Token), CancellationToken.None);
        bool aborted = false;
        try
        {
            while (!transfer.IsCompleted)
            {
                _pending ??= _reader.ReadAsync(_abort).AsTask();
                if (await Task.WhenAny(transfer, _pending).ConfigureAwait(false) == transfer)
                {
                    break;
                }

                CommandLine line = _pending.IsCompletedSuccessfully ? _pending.Result : new CommandLine(CommandLineStatus.EndOfStream);
                if (line.Status == CommandLineStatus.EndOfStream)
                {
                    _closing = true;
                    await cancellation.CancelAsync().ConfigureAwait(false);
                }
                else if (line.Verb == "ABOR")
                {
                    _pending = null;
                    aborted = true;
                    await cancellation.CancelAsync().ConfigureAwait(false);
                }
                else if (line.Verb == "STAT" && line.Argument.Length == 0)
                {
                    _pending = null;
                    await ReplyAsync(211, "Transfer in progress.").ConfigureAwait(false);
                    continue;
                }

                break;
            }
        }
        catch
        {
            // The control connection failed: the transfer must have ended before the session is closed under it.
            await cancellation.CancelAsync().ConfigureAwait(false);
            await transfer.ConfigureAwait(false);
            throw;
        }

        Reply reply = await transfer.ConfigureAwait(false);
        _transferEnded = Stopwatch.GetTimestamp();
        if (!_closing)
        {
            await ReplyAsync(reply).ConfigureAwait(false);
            if (aborted)
            {
                await ReplyAsync(226, "Abort processed.").ConfigureAwait(false);
            }
        }
    }

    /// <summary>Makes the data connection; on failure returns the reply to give instead.</summary>
    private async Task<(DataConnection? Data, Reply Failure)> ConnectDataAsync(DataChannel channel, bool secure, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(_settings.DataConnectionTimeout);
        DataConnection data;
        try
        {
            Socket socket = await channel.ConnectAsync(ReportForeignPeer, limit.Token).ConfigureAwait(false);
            data = new DataConnection(socket, IdleTimeout, cancellationToken);
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException or ObjectDisposedException)
        {
            return (null, cancellationToken.IsCancellationRequested ? Aborted : new Reply(425, "The data connection could not be opened."));
        }
        finally
        {
            // One connection per PASV, PORT or their extended forms.
            channel.Dispose();
        }

        if (!secure)
        {
            return (data, default);
        }

        try
        {
            await data.SecureAsync(_settings.Tls!.CreateServerOptions(), limit.Token).ConfigureAwait(false);

            // A client that identified itself with a certificate must do so with the same one here.
            if (_tls!.RemoteCertificate is { } certificate
                && !(data.RemoteCertificate is { } other && certificate.GetRawCertData().AsSpan().SequenceEqual(other.GetRawCertData())))
            {
                throw new AuthenticationException("The data connection presented a different certificate.");
            }

            return (data, default);
        }
        catch (Exception e) when (e is AuthenticationException or IOException or OperationCanceledException)
        {
            data.Abort();
            await data.DisposeAsync().ConfigureAwait(false);

            // An ABOR can arrive before this end has finished a handshake that the client already has (TLS 1.3): that is not
            // the handshake failing.
            if (cancellationToken.IsCancellationRequested)
            {
                return (null, Aborted);
            }

            _host.ReportHandshakeFailure(new TransferConnection(Protocol, _remote, isEncrypted: false), e);
            return (null, new Reply(522, "The TLS handshake on the data connection failed."));
        }
    }

    private void ReportForeignPeer(IPEndPoint? peer) => _host.ReportRefusal(
        new TransferConnection(Protocol, peer, _tls is not null), AuditAction.Connect, _session?.User.Name, "data connection from another address refused");

    private static Reply Aborted => new(426, "Connection closed; transfer aborted.");

    private static Reply TransferFailure(Exception e) => e switch
    {
        FileTransferException typed => ReplyFor(typed),
        OperationCanceledException or IOException or SocketException or ObjectDisposedException => new(426, "Connection closed; transfer aborted."),
        _ => new(451, "The transfer failed."),
    };

    private async Task RetrieveAsync(TransferSession session, string argument)
    {
        long offset = _restart;
        _restart = 0;
        if (await TakeDataChannelAsync().ConfigureAwait(false) is not { } channel)
        {
            return;
        }

        using (channel)
        {
            VirtualPath path = Resolve(session, argument);
            FileDownload download = await session.OpenDownloadAsync(path, _abort).ConfigureAwait(false);
            await using (download.ConfigureAwait(false))
            {
                if (offset > download.Entry.Length)
                {
                    await ReplyAsync(550, "The restart position is beyond the end of the file.").ConfigureAwait(false);
                    return;
                }

                // curl, for one, stops reading at the length SIZE gave and calls that success. Fail loudly instead.
                if (path == _shortSize && await session.GetResumeLengthAsync(path, _abort).ConfigureAwait(false) is { } kept && kept < download.Entry.Length)
                {
                    await ReplyAsync(450, "An upload of this file is waiting to be resumed; SIZE gave its length, not the file's.").ConfigureAwait(false);
                    return;
                }

                await SendAsync(channel, async (data, cancellationToken) =>
                {
                    Stream content = await download.OpenReadAsync(new ByteRange(offset), cancellationToken).ConfigureAwait(false);
                    await using (content.ConfigureAwait(false))
                    {
                        byte[] buffer = new byte[TransferBufferBytes];
                        int read;
                        while ((read = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                        {
                            await data.WriteAsync(buffer.AsMemory(0, read)).ConfigureAwait(false);
                        }
                    }
                }, download.CompleteAsync).ConfigureAwait(false);
            }
        }
    }

    /// <summary>The server-to-client direction: downloads and listings.</summary>
    private async Task SendAsync(DataChannel channel, Func<DataConnection, CancellationToken, Task> produce, Func<ValueTask>? delivered = null)
    {
        bool secure = _tls is not null && _protected;
        await ReplyAsync(150, "Opening the data connection.").ConfigureAwait(false);
        await TransferAsync(async cancellationToken =>
        {
            (DataConnection? data, Reply failure) = await ConnectDataAsync(channel, secure, cancellationToken).ConfigureAwait(false);
            if (data is null)
            {
                return failure;
            }

            await using (data.ConfigureAwait(false))
            {
                try
                {
                    await produce(data, cancellationToken).ConfigureAwait(false);
                    await data.FinishAsync().ConfigureAwait(false);
                    if (delivered is not null)
                    {
                        await delivered().ConfigureAwait(false);
                    }

                    return new Reply(226, "Transfer complete.");
                }
                catch (Exception e)
                {
                    // Reset, so that a partial file cannot look complete.
                    data.Abort();
                    return TransferFailure(e);
                }
            }
        }).ConfigureAwait(false);
    }

    private async Task StoreAsync(TransferSession session, VirtualPath path, bool append, bool unique)
    {
        long offset = append ? 0 : _restart;
        _restart = 0;
        if (await TakeDataChannelAsync().ConfigureAwait(false) is not { } channel)
        {
            return;
        }

        using (channel)
        {
            // Carry on a kept upload when the client continues exactly where it stopped: APPE, or REST with that length.
            FileUpload? upload = null;
            if (session.SupportsResume && (append || offset > 0)
                && await session.GetResumeLengthAsync(path, _abort).ConfigureAwait(false) is { } kept)
            {
                // Any other position comes from a client that has the committed file, or nothing, in mind while it sends
                // the rest of the cut upload: restarting from the committed file would join old data to new.
                if (!append && offset != kept)
                {
                    await ReplyAsync(550, string.Create(
                        CultureInfo.InvariantCulture,
                        $"An upload of this file was cut after {kept} bytes: resume there, or send the whole file.")).ConfigureAwait(false);
                    return;
                }

                upload = await session.ResumeUploadAsync(path, cancellationToken: _abort).ConfigureAwait(false);
            }
            else if ((append || offset > 0) && !await session.CanAddToFileAsync(path, _abort).ConfigureAwait(false))
            {
                // The client may be resuming an upload that has since been lost, to a restart for one. The file now there is
                // an older one, and adding to it, by APPE or after its first REST bytes, would join old data to new.
                await ReplyAsync(550, "No cut upload of this file is kept here, so adding to it could mix two files: send the whole file, without resuming.")
                    .ConfigureAwait(false);
                return;
            }

            bool resumed = upload is not null;
            upload ??= await session.OpenUploadAsync(
                path,
                new UploadOptions { Append = append, RestartAt = offset > 0 ? offset : null, Overwrite = !unique },
                _abort).ConfigureAwait(false);
            await using (upload.ConfigureAwait(false))
            {
                await ReceiveAsync(channel, upload, resumed, append && !resumed && upload.Replaces, unique ? $"FILE: {path.Name}" : "Opening the data connection.").ConfigureAwait(false);
            }
        }
    }

    private async Task ReceiveAsync(DataChannel channel, FileUpload upload, bool resumed, bool appendsToFile, string opening)
    {
        bool secure = _tls is not null && _protected;
        await ReplyAsync(150, opening).ConfigureAwait(false);
        await TransferAsync(async cancellationToken =>
        {
            // Whether there is anything worth keeping if the upload stops here.
            bool keep = resumed;
            DataConnection? data = null;

            // A read under TLS gives at most one record, so what is already waiting is gathered into one write to storage.
            // Nothing is held while there is nothing more to read, and what is held when the transfer fails is written first.
            byte[] buffer = new byte[TransferBufferBytes];
            int held = 0;
            async ValueTask WriteHeldAsync(CancellationToken token)
            {
                int count = held;
                held = 0;
                if (count > 0)
                {
                    await upload.WriteAsync(buffer.AsMemory(0, count), token).ConfigureAwait(false);
                    keep = true;
                }
            }

            try
            {
                (data, Reply failure) = await ConnectDataAsync(channel, secure, cancellationToken).ConfigureAwait(false);
                if (data is null)
                {
                    await InterruptedAsync(upload, keep).ConfigureAwait(false);
                    return failure;
                }

                int read;
                bool received = false;
                while ((read = await data.ReadAsync(buffer.AsMemory(held)).ConfigureAwait(false)) > 0)
                {
                    received = true;
                    held += read;
                    if (held == buffer.Length || !data.HasWaitingData)
                    {
                        await WriteHeldAsync(cancellationToken).ConfigureAwait(false);
                    }
                }

                await WriteHeldAsync(cancellationToken).ConfigureAwait(false);

                if (!data.EndedCleanly)
                {
                    data.Abort();
                    await InterruptedAsync(upload, keep).ConfigureAwait(false);
                    return new Reply(426, "The data connection closed without TLS close_notify; the upload is incomplete.");
                }

                try
                {
                    await data.FinishAsync().ConfigureAwait(false);
                }
                catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
                {
                    // The data is complete; the peer did not wait for our side of the close.
                }

                // An ABOR, or the client vanishing, may already be waiting on the control connection: let it be read first.
                if (_socket.Poll(0, SelectMode.SelectRead))
                {
                    await Task.Delay(100, cancellationToken).ConfigureAwait(false);
                }

                cancellationToken.ThrowIfCancellationRequested();

                // Appending nothing to a file changes nothing, so it is not published again and raises no upload event. A client
                // does this to finish a cut upload that already holds every byte, without knowing whether one is kept.
                if (appendsToFile && !received)
                {
                    return new Reply(226, "Nothing to add; the file is unchanged.");
                }

                await upload.CompleteAsync(cancellationToken).ConfigureAwait(false);
                return new Reply(226, "Transfer complete.");
            }
            catch (Exception e)
            {
                data?.Abort();
                if (held > 0 && e is not (QuotaExceededException or LimitExceededException or UploadRejectedException))
                {
                    // The transfer's own token may be what ended it, so these last bytes get a short time of their own.
                    using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    try
                    {
                        await WriteHeldAsync(limit.Token).ConfigureAwait(false);
                    }
                    catch (Exception refused) when (refused is QuotaExceededException or LimitExceededException)
                    {
                        // They take the upload over a limit, which is what the client has to be told.
                        e = refused;
                    }
                    catch (Exception unwritten) when (unwritten is FileTransferException or IOException or OperationCanceledException or InvalidOperationException)
                    {
                        // The session has ended or storage fails: what was written before is kept.
                    }
                }

                if (e is not (QuotaExceededException or LimitExceededException or UploadRejectedException))
                {
                    await InterruptedAsync(upload, keep).ConfigureAwait(false);
                }

                return TransferFailure(e);
            }
            finally
            {
                if (data is not null)
                {
                    await data.DisposeAsync().ConfigureAwait(false);
                }
            }
        }).ConfigureAwait(false);
    }

    /// <summary>Keeps an unfinished upload for resume where the storage can, and discards it otherwise.</summary>
    private static async ValueTask InterruptedAsync(FileUpload upload, bool keep)
    {
        try
        {
            if (keep && upload.Length > 0)
            {
                await upload.SuspendAsync().ConfigureAwait(false);
                return;
            }
        }
        catch (Exception e) when (e is FileTransferException or InvalidOperationException)
        {
            // It cannot be kept, or it has already ended.
        }

        await upload.AbortAsync().ConfigureAwait(false);
    }

    private async Task ListAsync(TransferSession session, string verb, string argument)
    {
        if (await TakeDataChannelAsync().ConfigureAwait(false) is not { } channel)
        {
            return;
        }

        using (channel)
        {
            VirtualPath path = session.Resolve(_directory, verb == "MLSD" ? argument : StripListOptions(argument));
            DateTimeOffset now = DateTimeOffset.UtcNow;
            void Format(StringBuilder text, FileEntry entry)
            {
                ReadOnlySpan<char> name = entry.Path.Value.AsSpan(entry.Path.Value.LastIndexOf('/') + 1);
                switch (verb)
                {
                    case "NLST":
                        text.Append(name);
                        break;
                    case "LIST":
                        ListingFormat.AppendList(text, entry, name, now);
                        break;
                    default:
                        ListingFormat.AppendMachine(text, entry, name, _facts, session.User.Permissions);
                        break;
                }

                text.Append("\r\n");
            }

            // The first entry is fetched before replying, so that a missing or forbidden directory gets 550 and no data connection.
            IAsyncEnumerator<FileEntry>? entries = session.EnumerateAsync(path, recursive: false, _abort).GetAsyncEnumerator(_abort);
            FileEntry? first = null;
            try
            {
                try
                {
                    first = await entries.MoveNextAsync().ConfigureAwait(false) ? entries.Current : null;
                }
                catch (PathNotFoundException)
                {
                    // LIST and NLST of a file list that file; MLSD is for directories only (RFC 3659 section 7).
                    FileEntry file = await session.StatAsync(path, _abort).ConfigureAwait(false) ?? throw new PathNotFoundException();
                    if (verb == "MLSD" || file.IsDirectory)
                    {
                        await ReplyAsync(501, "Not a directory.").ConfigureAwait(false);
                        return;
                    }

                    await entries.DisposeAsync().ConfigureAwait(false);
                    entries = null;
                    first = file;
                }

                // NLST names what can be fetched, so it leaves kept uploads out.
                IReadOnlyDictionary<string, long>? pending = entries is not null && verb != "NLST"
                    ? await PendingAsync(session, path, _abort).ConfigureAwait(false)
                    : null;
                var shown = new HashSet<string>(StringComparer.Ordinal);

                await SendAsync(channel, async (data, cancellationToken) =>
                {
                    var text = new StringBuilder();
                    for (FileEntry? entry = first; entry is not null;)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (pending is not null && !entry.IsDirectory && pending.TryGetValue(entry.Name, out long length))
                        {
                            shown.Add(entry.Name);
                            entry = Kept(entry.Path, length);
                        }

                        Format(text, entry);
                        entry = entries is not null && await entries.MoveNextAsync().ConfigureAwait(false) ? entries.Current : null;
                        if (text.Length >= TransferBufferBytes)
                        {
                            await WriteTextAsync(data, text).ConfigureAwait(false);
                        }
                    }

                    // New files that so far exist only as kept uploads.
                    foreach ((string name, long length) in pending ?? new Dictionary<string, long>())
                    {
                        if (!shown.Contains(name))
                        {
                            Format(text, Kept(path.Append(name), length));
                        }
                    }

                    if (text.Length > 0)
                    {
                        await WriteTextAsync(data, text).ConfigureAwait(false);
                    }
                }).ConfigureAwait(false);
            }
            finally
            {
                if (entries is not null)
                {
                    await entries.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }

    // Sends what a listing has so far, as UTF-8, and empties it. The buffers are borrowed, so that a long listing does not
    // make a string and an array of each stretch of it.
    private static async Task WriteTextAsync(DataConnection data, StringBuilder text)
    {
        char[] characters = ArrayPool<char>.Shared.Rent(text.Length);
        byte[] bytes = ArrayPool<byte>.Shared.Rent(Encoding.UTF8.GetMaxByteCount(text.Length));
        try
        {
            text.CopyTo(0, characters, 0, text.Length);
            int count = Encoding.UTF8.GetBytes(characters.AsSpan(0, text.Length), bytes);
            text.Clear();
            await data.WriteAsync(bytes.AsMemory(0, count)).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(characters);
            ArrayPool<byte>.Shared.Return(bytes);
        }
    }
}
