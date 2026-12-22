using System.Collections.Generic;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

/// <summary>
/// The named storage targets, from the <c>storage</c> object of the configuration and from
/// <see cref="OneFileTransferBuilder.AddStorage"/>. A registered service, for code that builds users of its own.
/// </summary>
public sealed class StorageTargets
{
    private readonly IReadOnlyDictionary<string, Storage> _targets;

    internal StorageTargets(IReadOnlyDictionary<string, Storage> targets) => _targets = targets;

    /// <summary>The target of this name.</summary>
    /// <exception cref="KeyNotFoundException">There is none.</exception>
    public Storage this[string name] => _targets[name];

    /// <summary>The names there are targets for.</summary>
    public IEnumerable<string> Names => _targets.Keys;
}
