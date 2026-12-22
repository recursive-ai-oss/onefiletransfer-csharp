using System.Globalization;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>What a <c>Range</c> field asks of a representation.</summary>
public enum RangeOutcome
{
    /// <summary>Send the whole representation with 200.</summary>
    Whole,

    /// <summary>Send the range with 206.</summary>
    Partial,

    /// <summary>Reply 416 with <c>Content-Range: bytes */length</c>.</summary>
    Unsatisfiable,
}

/// <summary>A run of bytes of a representation (RFC 9110 §14).</summary>
/// <param name="Offset">The first byte.</param>
/// <param name="Length">The number of bytes.</param>
public readonly record struct HttpRange(long Offset, long Length)
{
    /// <summary>The <c>Content-Range</c> value of a 206 reply.</summary>
    public string ToContentRange(long completeLength) =>
        string.Create(CultureInfo.InvariantCulture, $"bytes {Offset}-{Offset + Length - 1}/{completeLength}");

    /// <summary>
    /// Applies a <c>Range</c> field to a representation of <paramref name="completeLength"/> bytes. Only one range is served: a
    /// request for several, another unit or bad syntax gets the whole, which §14.2 allows.
    /// </summary>
    public static RangeOutcome Evaluate(string? header, long completeLength, out HttpRange range)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(completeLength);
        range = default;
        if (header is null || !header.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase))
        {
            return RangeOutcome.Whole;
        }

        ReadOnlySpan<char> spec = header.AsSpan(6).Trim(" \t");
        int dash = spec.IndexOf('-');
        if (dash < 0 || !TryNumber(spec[..dash], out long? first) || !TryNumber(spec[(dash + 1)..], out long? last)
            || (first is null && last is null) || last < first)
        {
            return RangeOutcome.Whole;
        }

        if (first is null)
        {
            long suffix = Math.Min(last!.Value, completeLength);
            range = new HttpRange(completeLength - suffix, suffix);
            return suffix == 0 ? RangeOutcome.Unsatisfiable : RangeOutcome.Partial;
        }

        if (first >= completeLength)
        {
            return RangeOutcome.Unsatisfiable;
        }

        long end = Math.Min(last ?? long.MaxValue, completeLength - 1);
        range = new HttpRange(first.Value, end - first.Value + 1);
        return RangeOutcome.Partial;
    }

    // Digits, or nothing. A number too large for a long is past any end, so it saturates.
    private static bool TryNumber(ReadOnlySpan<char> text, out long? value)
    {
        value = null;
        if (text.ContainsAnyExceptInRange('0', '9'))
        {
            return false;
        }

        if (!text.IsEmpty)
        {
            value = long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long parsed) ? parsed : long.MaxValue;
        }

        return true;
    }
}
