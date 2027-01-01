namespace BmsWache.Core.Classification;

public interface IVaultClassifier
{
    VaultKind ClassifyPath(string objectPath);

    // Exclude the app's own store from the foreign store count.
    VaultKind ClassifyOwner(string processName);
}
