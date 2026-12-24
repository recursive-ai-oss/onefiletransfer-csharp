namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// How large the parts of one streamed upload are. The expected length is the peer's claim and nothing has arrived to back it,
/// so it raises the first parts only so far; beyond that, parts grow as data really comes in.
/// </summary>
internal static class PartSizes
{
    /// <summary>What a claimed length alone may make the parts.</summary>
    public const int FromClaim = 64 * 1024 * 1024;

    private const int Largest = 512 * 1024 * 1024;

    private const int PartsPerDoubling = 64;

    /// <summary>The size of part <paramref name="number"/>, from 1.</summary>
    public static int Of(int number, int configured, long? expectedLength, int maxParts)
    {
        // What makes a file of the expected length fit. All parts but the last are equal whenever this is at most FromClaim,
        // which some services require.
        long expected = expectedLength ?? 0;
        long first = Math.Max(configured, FromClaim);
        long needed = Fitting(expected, maxParts);
        if (needed > first)
        {
            // The smaller parts at the start hold less, which the others make up for.
            needed = Fitting(expected, maxParts - (4 * PartsPerDoubling));
        }

        long target = Math.Clamp(needed, configured, Math.Max(configured, Largest));
        first = Math.Min(target, first);
        return (int)Math.Min(target, first << Math.Min((number - 1) / PartsPerDoubling, 10));
    }

    private static long Fitting(long length, int parts) => (length / parts) + (length % parts > 0 ? 1 : 0);
}
