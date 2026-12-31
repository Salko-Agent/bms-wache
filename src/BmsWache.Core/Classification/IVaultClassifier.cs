namespace BmsWache.Core.Classification;

public interface IVaultClassifier
{
    /// <summary>Which credential store the accessed path belongs to.</summary>
    VaultKind ClassifyPath(string objectPath);

    /// <summary>
    /// The store a process legitimately owns. Reading one's own store is normal
    /// behaviour and must not contribute to a threat score.
    /// </summary>
    VaultKind ClassifyOwner(string processName);
}
