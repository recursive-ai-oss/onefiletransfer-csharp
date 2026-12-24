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
        long needed = (expected / maxParts) + (expected % maxParts > 0 ? 1 : 0);
        long target = Math.Clamp(needed, configured, Math.Max(configured, Largest));
        long first = Math.Min(target, Math.Max(configured, FromClaim));
        return (int)Math.Min(target, first << Math.Min((number - 1) / PartsPerDoubling, 10));
    }
}
