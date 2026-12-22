using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>Shared Key and service SAS signing for the Blob service.</summary>
internal static class AzureSignature
{
    // "Authorize with Shared Key": these standard headers, in this order, empty when absent. Content-Length is empty when zero.
    private static readonly string[] StandardHeaders =
    [
        "Content-Encoding", "Content-Language", "Content-Length", "Content-MD5", "Content-Type", "Date",
        "If-Modified-Since", "If-Match", "If-None-Match", "If-Unmodified-Since", "Range",
    ];

    /// <param name="method">The HTTP method.</param>
    /// <param name="account">The account name.</param>
    /// <param name="encodedPath">The path of the request URI, encoded as sent.</param>
    /// <param name="query">The query parameters, not encoded.</param>
    /// <param name="headers">All headers of the request.</param>
    public static string StringToSign(
        string method,
        string account,
        string encodedPath,
        IEnumerable<KeyValuePair<string, string>> query,
        IReadOnlyCollection<(string Name, string Value)> headers)
    {
        var text = new StringBuilder(method).Append('\n');
        foreach (string standard in StandardHeaders)
        {
            string value = headers.FirstOrDefault(h => h.Name.Equals(standard, StringComparison.OrdinalIgnoreCase)).Value ?? "";
            text.Append(standard == "Content-Length" && value == "0" ? "" : value).Append('\n');
        }

#pragma warning disable CA1308 // The canonical form is lower case.
        foreach ((string name, string value) in headers
            .Where(static h => h.Name.StartsWith("x-ms-", StringComparison.OrdinalIgnoreCase))
            .Select(static h => (h.Name.ToLowerInvariant(), h.Value))
            .OrderBy(static h => h.Item1, StringComparer.Ordinal))
        {
            text.Append(name).Append(':').Append(value.Trim()).Append('\n');
        }

        text.Append('/').Append(account).Append(encodedPath);
        foreach (IGrouping<string, string> parameter in query
            .GroupBy(static p => p.Key.ToLowerInvariant(), static p => p.Value)
            .OrderBy(static g => g.Key, StringComparer.Ordinal))
        {
            text.Append('\n').Append(parameter.Key).Append(':').Append(string.Join(',', parameter.Order(StringComparer.Ordinal)));
        }
#pragma warning restore CA1308

        return text.ToString();
    }

    public static string Sign(byte[] key, string stringToSign) =>
        Convert.ToBase64String(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(stringToSign)));

    /// <summary>"Create a service SAS", the string to sign of version 2020-12-06 and later.</summary>
    public static string SasStringToSign(
        string permissions,
        string start,
        string expiry,
        string canonicalizedResource,
        string protocol,
        string version,
        string signedResource) =>
        string.Join('\n', permissions, start, expiry, canonicalizedResource, "", "", protocol, version, signedResource, "", "", "", "", "", "", "");

    /// <summary>The query string of a service SAS for a blob, or for a container when <paramref name="blob"/> is null.</summary>
    public static string SasQuery(
        AzureCredential credential,
        string version,
        string container,
        string? blob,
        string permissions,
        DateTimeOffset expiresOn,
        bool httpsOnly)
    {
        string expiry = expiresOn.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        string resource = $"/blob/{credential.AccountName}/{container}" + (blob is null ? "" : "/" + blob);
        string protocol = httpsOnly ? "https" : "https,http";
        string kind = blob is null ? "c" : "b";
        string signature = Sign(credential.Key!, SasStringToSign(permissions, "", expiry, resource, protocol, version, kind));
        return $"sv={version}&spr={Uri.EscapeDataString(protocol)}&se={Uri.EscapeDataString(expiry)}&sr={kind}"
            + $"&sp={Uri.EscapeDataString(permissions)}&sig={Uri.EscapeDataString(signature)}";
    }
}
