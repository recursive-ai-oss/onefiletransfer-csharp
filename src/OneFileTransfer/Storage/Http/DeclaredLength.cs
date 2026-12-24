namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>A stream that knows how much it is meant to yield before it has, such as a request body.</summary>
internal interface IDeclaredLength
{
    long? DeclaredLength { get; }
}

internal static class DeclaredLengths
{
    /// <summary>What is left to read of <paramref name="content"/>, as far as it says.</summary>
    public static long? Of(Stream content) =>
        content is IDeclaredLength declared ? declared.DeclaredLength
        : content.CanSeek ? Math.Max(0, content.Length - content.Position)
        : null;
}
