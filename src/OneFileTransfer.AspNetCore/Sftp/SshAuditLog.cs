using System;
using System.Net;
using System.Text;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneFileTransfer.AspNetCore.Logging;

internal static partial class FileTransferLog
{
    public const string SshCategory = "RecursiveAI.OneFileTransfer.Ssh";

    private const int MaxTextLength = 256;

    [LoggerMessage(EventId = 1400, EventName = "SshAuthentication",
        Message = "SSH authentication {Result} from {RemoteAddress}: user {UserName}, method {Method}, key {KeyFingerprint}, query {Query}, {Reason} (connection {ConnectionId})")]
    public static partial void SshAuthentication(
        ILogger logger, LogLevel level, string result, string? remoteAddress, string? userName, string method, string? keyFingerprint,
        bool query, string? reason, string connectionId);

    [LoggerMessage(EventId = 1401, EventName = "SshPolicy", Level = LogLevel.Debug,
        Message = "SSH login of {UserName} from {RemoteAddress} was given its session rules (connection {ConnectionId})")]
    public static partial void SshPolicy(ILogger logger, string? userName, string? remoteAddress, string connectionId);

    [LoggerMessage(EventId = 1402, EventName = "SshSession", Level = LogLevel.Information,
        Message = "SSH {Kind} session {State} for {UserName} from {RemoteAddress}: {Subsystem}, exit status {ExitStatus}, {Failure} (connection {ConnectionId})")]
    public static partial void SshSession(
        ILogger logger, SshSessionKind kind, string state, string? userName, string? remoteAddress, string? subsystem, int? exitStatus,
        string? failure, string connectionId);

    [LoggerMessage(EventId = 1403, EventName = "SshForward", Level = LogLevel.Information,
        Message = "SSH forward {ChannelType} to {Target} for {UserName} from {RemoteAddress} (connection {ConnectionId})")]
    public static partial void SshForward(
        ILogger logger, string channelType, string? target, string? userName, string? remoteAddress, string connectionId);

    [LoggerMessage(EventId = 1404, EventName = "SshRefusal",
        Message = "SSH refused {Subject} {Subsystem} from {RemoteAddress}, user {UserName}: {Reason} (connection {ConnectionId})")]
    public static partial void SshRefusal(
        ILogger logger, LogLevel level, string? subject, string? subsystem, string? remoteAddress, string? userName, string? reason,
        string connectionId);

    // What a client sent: kept short, and on one line whatever it holds.
    internal static string? Untrusted(string? text)
    {
        if (text is null)
        {
            return null;
        }

        var clean = new StringBuilder(Math.Min(text.Length, MaxTextLength));
        for (int i = 0; i < text.Length && i < MaxTextLength; i++)
        {
            char c = text[i];
            clean.Append(char.IsControl(c) || c is '\u2028' or '\u2029' ? '?' : c);
        }

        return clean.ToString();
    }
}

/// <summary>
/// Writes what the SSH layer records to the application's log, and passes it on to the sink the application set. Passwords
/// and keys are not part of the records; command lines, which may hold secrets, are not logged.
/// </summary>
internal sealed class SshAuditLog(ILogger logger, ISshAuditSink? next) : ISshAuditSink
{
    // Arguments are worked out into locals first: they are cheap, and records are far rarer than the bytes they report.
    public void Record(SshAuditEvent auditEvent)
    {
        string? address = (auditEvent.RemoteEndPoint as IPEndPoint)?.Address.ToString();
        string id = auditEvent.ConnectionId;
        switch (auditEvent)
        {
            case SshAuthenticationAudit a:
                {
                    LogLevel level = a.Accepted ? LogLevel.Debug : LogLevel.Information;
                    string result = a.Accepted ? "accepted" : "rejected";
                    string? user = FileTransferLog.Untrusted(a.UserName);
                    string method = FileTransferLog.Untrusted(a.Method) ?? "";
                    string? refusal = FileTransferLog.Untrusted(a.Refusal);
                    FileTransferLog.SshAuthentication(logger, level, result, address, user, method, a.KeyFingerprint, a.IsQuery, refusal, id);
                    break;
                }

            case SshPolicyAudit p:
                {
                    string? user = FileTransferLog.Untrusted(p.Principal.Name);
                    FileTransferLog.SshPolicy(logger, user, address, id);
                    break;
                }

            case SshSessionAudit s:
                {
                    string state = s.ExitStatus is null ? "started" : "ended";
                    string? user = FileTransferLog.Untrusted(s.Principal.Name);
                    string? subsystem = s.Kind == SshSessionKind.Subsystem ? FileTransferLog.Untrusted(s.Detail) : null;
                    FileTransferLog.SshSession(logger, s.Kind, state, user, address, subsystem, s.ExitStatus, s.FailureType, id);
                    break;
                }

            case SshForwardAudit f:
                {
                    string channel = FileTransferLog.Untrusted(f.ChannelType) ?? "";
                    string? target = FileTransferLog.Untrusted(f.Target);
                    string? user = FileTransferLog.Untrusted(f.Principal.Name);
                    FileTransferLog.SshForward(logger, channel, target, user, address, id);
                    break;
                }

            case SshRefusalAudit r:
                {
                    // A connection that never logged in is the everyday scanner; anything a logged-in user is refused stands out.
                    LogLevel level = r.PrincipalName is null ? LogLevel.Information : LogLevel.Warning;
                    string? subject = FileTransferLog.Untrusted(r.Subject);
                    string? subsystem = r.Subject == "subsystem" ? FileTransferLog.Untrusted(r.Target) : null;
                    string? user = FileTransferLog.Untrusted(r.PrincipalName);
                    string? reason = FileTransferLog.Untrusted(r.Reason);
                    FileTransferLog.SshRefusal(logger, level, subject, subsystem, address, user, reason, id);
                    break;
                }
        }

        next?.Record(auditEvent);
    }
}
