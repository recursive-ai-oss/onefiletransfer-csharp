using System.Net;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Ftp;

/// <summary>What the client and the server both need of the protocol and its connections.</summary>
internal static class FtpWire
{
    /// <summary>The <c>time-val</c> of RFC 3659 section 2.3 without its optional fraction, in UTC.</summary>
    public const string TimeFormat = "yyyyMMddHHmmss";

    /// <summary>UTF-8 (RFC 2640) that refuses what is not well formed instead of replacing it.</summary>
    public static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>The IPv4 address inside an IPv4-mapped IPv6 one, so that addresses from either kind of socket compare.</summary>
    public static IPAddress Unmap(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}
