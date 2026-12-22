using System.Globalization;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>HTTP dates (RFC 9110 §5.6.7).</summary>
public static class HttpDate
{
    private static readonly string[] Formats =
    [
        "ddd, dd MMM yyyy HH':'mm':'ss 'GMT'",
        "dddd, dd-MMM-yy HH':'mm':'ss 'GMT'",
        "ddd MMM d HH':'mm':'ss yyyy",
    ];

    /// <summary>Writes the preferred form, such as <c>Sun, 06 Nov 1994 08:49:37 GMT</c>. Fractions of a second are dropped.</summary>
    public static string Format(DateTimeOffset value) => value.ToUniversalTime().ToString("r", CultureInfo.InvariantCulture);

    /// <summary>Reads any of the three forms a recipient must accept.</summary>
    public static bool TryParse(string? text, out DateTimeOffset value)
    {
        if (!DateTimeOffset.TryParseExact(
                text,
                Formats,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AllowInnerWhite,
                out value))
        {
            return false;
        }

        // A two-digit year more than 50 years ahead means the past century.
        if (value.Year > DateTimeOffset.UtcNow.Year + 50 && text!.Contains('-', StringComparison.Ordinal))
        {
            value = value.AddYears(-100);
        }

        return true;
    }
}
