using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneFileTransfer.Auditing;

namespace RecursiveAI.OneFileTransfer.AspNetCore.Logging;

/// <summary>What is written to <see cref="ILogger"/>. The event ids are part of the public contract.</summary>
internal static partial class FileTransferLog
{
    public const string Category = "RecursiveAI.OneFileTransfer";
    public const string AuditCategory = "RecursiveAI.OneFileTransfer.Audit";

    public static void Audit(ILogger logger, AuditEvent audit)
    {
        LogLevel level = audit.Outcome switch
        {
            AuditOutcome.Started => LogLevel.Debug,
            AuditOutcome.Denied or AuditOutcome.Failed or AuditOutcome.Aborted => LogLevel.Warning,
            _ => LogLevel.Information,
        };
        if (!logger.IsEnabled(level))
        {
            return;
        }

        (int id, string name) = audit.Action switch
        {
            AuditAction.Login => (1000, "Login"),
            AuditAction.Upload => (1001, "Upload"),
            AuditAction.Download => (1002, "Download"),
            AuditAction.Delete => (1003, "Delete"),
            AuditAction.Rename => (1004, "Rename"),
            AuditAction.Copy => (1005, "Copy"),
            AuditAction.CreateDirectory => (1006, "CreateDirectory"),
            AuditAction.Access => (1007, "Access"),
            AuditAction.ResolvePath => (1008, "ResolvePath"),
            AuditAction.Connect => (1009, "Connect"),
            AuditAction.Handler => (1010, "Handler"),
            AuditAction.Handshake => (1011, "Handshake"),
            AuditAction.EndSession => (1012, "EndSession"),
            _ => (1099, "Other"),
        };
        logger.Log(level, new EventId(id, name), new AuditState(name, audit), null, static (state, _) => state.ToString());
    }

    [LoggerMessage(EventId = 1100, EventName = "RequestFailed", Level = LogLevel.Error, Message = "A {Protocol} request failed.")]
    public static partial void RequestFailed(ILogger logger, Exception error, string protocol);

    [LoggerMessage(EventId = 1101, EventName = "EventHandlerFailed", Level = LogLevel.Error, Message = "A file transfer event handler failed.")]
    public static partial void EventHandlerFailed(ILogger logger, Exception error);

    [LoggerMessage(EventId = 1102, EventName = "ProtocolError", Level = LogLevel.Error, Message = "The {Protocol} server reported an error.")]
    public static partial void ProtocolError(ILogger logger, Exception error, string protocol);

    [LoggerMessage(EventId = 1103, EventName = "PathBaseMismatch", Level = LogLevel.Error,
        Message = "A {Protocol} request was refused: the application is served under the path base {PathBase}, which the PathBase setting of the mapping does not start with.")]
    public static partial void PathBaseMismatch(ILogger logger, string protocol, string pathBase);

    [LoggerMessage(EventId = 1200, EventName = "FtpServerStarted", Level = LogLevel.Information, Message = "The FTP server is listening on {EndPoint}.")]
    public static partial void FtpServerStarted(ILogger logger, System.Net.IPEndPoint endPoint);

    [LoggerMessage(EventId = 1201, EventName = "FtpServerStopped", Level = LogLevel.Information, Message = "The FTP server has stopped.")]
    public static partial void FtpServerStopped(ILogger logger);

    [LoggerMessage(EventId = 1203, EventName = "SftpServerStarted", Level = LogLevel.Information, Message = "The SFTP server is listening on {EndPoint}.")]
    public static partial void SftpServerStarted(ILogger logger, System.Net.IPEndPoint endPoint);

    [LoggerMessage(EventId = 1204, EventName = "SftpServerStopped", Level = LogLevel.Information, Message = "The SFTP server has stopped.")]
    public static partial void SftpServerStopped(ILogger logger);

    [LoggerMessage(EventId = 1202, EventName = "ReceiptsAbandoned", Level = LogLevel.Warning,
        Message = "The shutdown timeout passed while AS2 receipts were still being delivered.")]
    public static partial void ReceiptsAbandoned(ILogger logger);

    [LoggerMessage(EventId = 1300, EventName = "IdentitySignInRefused", Level = LogLevel.Information,
        Message = "An Identity sign-in was refused: {Reason}.")]
    public static partial void IdentitySignInRefused(ILogger logger, string reason);

    // The same fields for every action, so that a query over them needs no knowledge of which action it was.
    private readonly struct AuditState(string action, AuditEvent audit) : IReadOnlyList<KeyValuePair<string, object?>>
    {
        private const string Template =
            "{Action} {Outcome} over {Protocol} from {RemoteAddress}: user {UserName}, path {Path}, target {TargetPath}, {Bytes} bytes, {Detail} (connection {ConnectionId})";

        public int Count => 11;

        public KeyValuePair<string, object?> this[int index] => index switch
        {
            0 => new("Action", action),
            1 => new("Outcome", audit.Outcome),
            2 => new("Protocol", audit.Protocol),
            3 => new("RemoteAddress", audit.RemoteEndPoint?.Address.ToString()),
            4 => new("UserName", audit.UserName),
            5 => new("Path", audit.Path),
            6 => new("TargetPath", audit.TargetPath),
            7 => new("Bytes", audit.Bytes),
            8 => new("Detail", audit.Detail),
            9 => new("ConnectionId", audit.ConnectionId),
            10 => new("{OriginalFormat}", Template),
            _ => throw new ArgumentOutOfRangeException(nameof(index)),
        };

        public IEnumerator<KeyValuePair<string, object?>> GetEnumerator()
        {
            for (int i = 0; i < Count; i++)
            {
                yield return this[i];
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

        public override string ToString() => string.Create(
            CultureInfo.InvariantCulture,
            $"{action} {audit.Outcome} over {audit.Protocol} from {audit.RemoteEndPoint?.Address}: user {audit.UserName}, path {audit.Path}, target {audit.TargetPath}, {audit.Bytes} bytes, {audit.Detail} (connection {audit.ConnectionId})");
    }
}
