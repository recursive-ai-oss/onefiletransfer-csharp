using System.Collections;
using RecursiveAI.OneFileTransfer.Auditing;

namespace OneFileTransfer.Tests;

/// <summary>The audit events a server has raised so far. Read over a copy, because a server may still be adding to it.</summary>
public sealed class AuditLog : IReadOnlyList<AuditEvent>
{
    private readonly Lock _lock = new();
    private readonly List<AuditEvent> _events = [];

    public int Count => Copy().Length;

    public AuditEvent this[int index] => Copy()[index];

    public void Add(AuditEvent audit)
    {
        lock (_lock)
        {
            _events.Add(audit);
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _events.Clear();
        }
    }

    public IEnumerator<AuditEvent> GetEnumerator() => ((IEnumerable<AuditEvent>)Copy()).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    private AuditEvent[] Copy()
    {
        lock (_lock)
        {
            return [.. _events];
        }
    }
}
