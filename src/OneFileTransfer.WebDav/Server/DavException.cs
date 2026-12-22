using System.Xml.Linq;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>Ends a request with a status, and optionally the precondition element of RFC 4918 §16.</summary>
internal sealed class DavException(int status, XElement? error = null) : Exception
{
    public int Status { get; } = status;

    public XElement? Error { get; } = error;
}

/// <summary>Locks stand in the way of members of a collection: each is reported in a multistatus.</summary>
internal sealed class LockedException(IReadOnlyList<VirtualPath> blocked, bool membersOnly) : Exception
{
    /// <summary>The store paths of the locks' roots.</summary>
    public IReadOnlyList<VirtualPath> Blocked { get; } = blocked;

    /// <summary>Only resources below the request's one are blocked.</summary>
    public bool MembersOnly { get; } = membersOnly;
}
