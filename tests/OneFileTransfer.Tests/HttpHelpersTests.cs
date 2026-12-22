using RecursiveAI.OneFileTransfer.Http;

namespace OneFileTransfer.Tests;

public sealed class HttpHelpersTests
{
    private static readonly DateTimeOffset Modified = new(1994, 11, 6, 8, 49, 37, 500, TimeSpan.Zero);
    private const string Date = "Sun, 06 Nov 1994 08:49:37 GMT";

    [Theory]
    [InlineData(Date)]
    [InlineData("Sunday, 06-Nov-94 08:49:37 GMT")]
    [InlineData("Sun Nov  6 08:49:37 1994")]
    public void TheThreeDateFormsAreRead(string text)
    {
        Assert.True(HttpDate.TryParse(text, out DateTimeOffset value));
        Assert.Equal(Date, HttpDate.Format(value));
        Assert.Equal(Date, HttpDate.Format(Modified));
        Assert.False(HttpDate.TryParse("yesterday", out _));
    }

    [Theory]
    [InlineData(null, RangeOutcome.Whole, 0, 0)]
    [InlineData("bytes=0-9", RangeOutcome.Partial, 0, 10)]
    [InlineData("bytes=90-", RangeOutcome.Partial, 90, 10)]
    [InlineData("bytes=-10", RangeOutcome.Partial, 90, 10)]
    [InlineData("bytes=-1000", RangeOutcome.Partial, 0, 100)]
    [InlineData("bytes=50-99999999999999999999", RangeOutcome.Partial, 50, 50)]
    [InlineData("bytes=100-", RangeOutcome.Unsatisfiable, 0, 0)]
    [InlineData("bytes=-0", RangeOutcome.Unsatisfiable, 0, 0)]
    [InlineData("bytes=9-1", RangeOutcome.Whole, 0, 0)]
    [InlineData("bytes=0-1,5-6", RangeOutcome.Whole, 0, 0)]
    [InlineData("bytes=a-b", RangeOutcome.Whole, 0, 0)]
    [InlineData("bytes=-", RangeOutcome.Whole, 0, 0)]
    [InlineData("items=0-1", RangeOutcome.Whole, 0, 0)]
    public void Ranges(string? header, RangeOutcome outcome, long offset, long length)
    {
        Assert.Equal(outcome, ByteRange.Evaluate(header, 100, out ByteRange range));
        if (outcome == RangeOutcome.Partial)
        {
            Assert.Equal(new ByteRange(offset, length), range);
        }
    }

    [Theory]
    [InlineData("GET", "If-None-Match", "\"v1\"", true, PreconditionResult.NotModified)]
    [InlineData("GET", "If-None-Match", "\"x\", W/\"v1\"", true, PreconditionResult.NotModified)]
    [InlineData("GET", "If-None-Match", "garbage", true, PreconditionResult.Proceed)]
    [InlineData("PUT", "If-None-Match", "garbage", true, PreconditionResult.PreconditionFailed)]
    [InlineData("PUT", "If-None-Match", "*", true, PreconditionResult.PreconditionFailed)]
    [InlineData("PUT", "If-None-Match", "*", false, PreconditionResult.Proceed)]
    [InlineData("PUT", "If-Match", "\"v1\"", true, PreconditionResult.Proceed)]
    [InlineData("PUT", "If-Match", "W/\"v1\"", true, PreconditionResult.PreconditionFailed)]
    [InlineData("PUT", "If-Match", "\"v2\"", true, PreconditionResult.PreconditionFailed)]
    [InlineData("PUT", "If-Match", "*", false, PreconditionResult.PreconditionFailed)]
    [InlineData("GET", "If-Modified-Since", Date, true, PreconditionResult.NotModified)]
    [InlineData("GET", "If-Modified-Since", "Sun, 06 Nov 1994 08:49:36 GMT", true, PreconditionResult.Proceed)]
    [InlineData("PUT", "If-Unmodified-Since", Date, true, PreconditionResult.Proceed)]
    [InlineData("PUT", "If-Unmodified-Since", "Sun, 06 Nov 1994 08:49:36 GMT", true, PreconditionResult.PreconditionFailed)]
    public void Preconditions(string method, string name, string value, bool exists, PreconditionResult expected)
    {
        var headers = new HttpFields { { name, value } };
        HttpEntityTag? tag = exists ? new HttpEntityTag("v1") : null;

        Assert.Equal(expected, HttpPreconditions.Evaluate(method, headers, exists, tag, exists ? Modified : null));
    }

    [Fact]
    public void IfRangeNeedsTheCurrentStrongValidator()
    {
        var tag = new HttpEntityTag("v1");
        Assert.True(HttpPreconditions.IfRangeAllows([], tag, Modified));
        Assert.True(HttpPreconditions.IfRangeAllows(new() { { "If-Range", "\"v1\"" } }, tag, Modified));
        Assert.True(HttpPreconditions.IfRangeAllows(new() { { "If-Range", Date } }, tag, Modified));
        Assert.False(HttpPreconditions.IfRangeAllows(new() { { "If-Range", "W/\"v1\"" } }, tag, Modified));
        Assert.False(HttpPreconditions.IfRangeAllows(new() { { "If-Range", "\"v2\"" } }, tag, Modified));
    }
}
