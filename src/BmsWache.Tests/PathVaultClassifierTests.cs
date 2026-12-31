using BmsWache.Core.Classification;
using Xunit;

namespace BmsWache.Tests;

public sealed class PathVaultClassifierTests
{
    private const string BraveDecoy =
        @"C:\Users\x\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data";

    private const string ChromeReal =
        @"C:\Users\x\AppData\Local\Google\Chrome\User Data\Default\Login Data";

    private readonly PathVaultClassifier _plain = new();
    private readonly PathVaultClassifier _armed = new([BraveDecoy]);

    [Fact]
    public void DecoyWinsOverThePathRuleForTheSameLocation()
    {
        // Decoys sit inside real credential-store locations, because that is the
        // only place a thief looks. Without the decoy list the very same path is
        // indistinguishable from a genuine Brave profile.
        Assert.Equal(VaultKind.Brave, _plain.ClassifyPath(BraveDecoy));
        Assert.Equal(VaultKind.Decoy, _armed.ClassifyPath(BraveDecoy));
    }

    [Fact]
    public void DecoySurvivesPackageRedirection()
    {
        // Windows reports a redirected path for packaged applications, so the
        // absolute path from the audit record can differ from the one the decoy
        // was created under.
        const string Redirected =
            @"C:\Users\x\AppData\Local\Packages\Some.App_abc\LocalCache\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data";

        Assert.Equal(VaultKind.Decoy, _armed.ClassifyPath(Redirected));
    }

    [Fact]
    public void RealStoresAreNotMistakenForDecoys() =>
        Assert.Equal(VaultKind.Chrome, _armed.ClassifyPath(ChromeReal));

    [Theory]
    [InlineData(@"C:\Users\x\AppData\Roaming\discord\Local Storage\leveldb\000003.log", VaultKind.Discord)]
    [InlineData(@"C:\Users\x\.ssh\id_ed25519", VaultKind.Ssh)]
    [InlineData(@"C:\Users\x\AppData\Roaming\FileZilla\sitemanager.xml", VaultKind.FileTransfer)]
    [InlineData(@"C:\Users\x\AppData\Roaming\Exodus\exodus.wallet\seed.seco", VaultKind.Wallet)]
    [InlineData(@"C:\Users\x\Documents\notes.txt", VaultKind.Unknown)]
    public void ClassifyPath_MapsKnownStores(string path, VaultKind expected) =>
        Assert.Equal(expected, _plain.ClassifyPath(path));

    [Theory]
    [InlineData("chrome", VaultKind.Chrome)]
    [InlineData("Discord", VaultKind.Discord)]
    [InlineData("git", VaultKind.Ssh)]
    [InlineData("explorer", VaultKind.Unknown)]
    public void ClassifyOwner_MapsProcessToOwnStore(string processName, VaultKind expected) =>
        Assert.Equal(expected, _plain.ClassifyOwner(processName));
}
