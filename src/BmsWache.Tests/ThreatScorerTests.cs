using BmsWache.Core.Classification;
using BmsWache.Core.Events;
using BmsWache.Core.Processes;
using BmsWache.Core.Scoring;
using Xunit;

namespace BmsWache.Tests;

public sealed class ThreatScorerTests
{
    private const string LocalAppData = @"C:\Users\x\AppData\Local";
    private const string RoamingAppData = @"C:\Users\x\AppData\Roaming";

    private static readonly DateTimeOffset Now = new(2026, 12, 31, 12, 0, 0, TimeSpan.Zero);

    private const string DecoyPath =
        @"C:\Users\x\AppData\Local\Vivaldi\User Data\Default\Login Data";

    private readonly PathVaultClassifier _classifier = new([DecoyPath]);
    private readonly ThreatScorer _scorer;

    public ThreatScorerTests() => _scorer = new ThreatScorer(_classifier);

    [Fact]
    public void OwnStoreAccessIsIgnoredRegardlessOfFileCount()
    {
        ThreatAssessment result = Evaluate(
            Signed("chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            $@"{LocalAppData}\Google\Chrome\User Data\Local State",
            $@"{LocalAppData}\Google\Chrome\User Data\Default\Login Data",
            $@"{LocalAppData}\Google\Chrome\User Data\Default\Network\Cookies");

        Assert.Equal(0, result.Score);
        Assert.Equal(ThreatVerdict.Ignore, result.Verdict);
    }

    [Fact]
    public void GitReadingSshKeyIsIgnored()
    {
        ThreatAssessment result = Evaluate(
            Signed("git", @"C:\Program Files\Git\bin\git.exe"),
            @"C:\Users\x\.ssh\id_ed25519");

        Assert.Equal(ThreatVerdict.Ignore, result.Verdict);
    }

    [Fact]
    public void BrowserImportingFromAnotherBrowserIsReportedButNotIntervened()
    {
        ThreatAssessment result = Evaluate(
            Signed("msedge", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            $@"{LocalAppData}\Google\Chrome\User Data\Local State",
            $@"{LocalAppData}\Google\Chrome\User Data\Default\Login Data");

        Assert.Equal(85, result.Score);
        Assert.Equal(ThreatVerdict.Report, result.Verdict);
    }

    [Fact]
    public void ExplorerTouchingASingleForeignStoreTriggersIntervention()
    {
        ThreatAssessment result = Evaluate(
            Signed("explorer", @"C:\WINDOWS\explorer.exe"),
            $@"{LocalAppData}\Google\Chrome\User Data\Default\Login Data");

        Assert.Equal(100, result.Score);
        Assert.Equal(ThreatVerdict.Intervene, result.Verdict);
        Assert.Contains(result.Reasons, r => r.Code == ThreatReasonCode.ProcessNeverReadsCredentials);
    }

    [Fact]
    public void HijackedBrowserReadingForeignStoresTriggersIntervention()
    {
        ThreatAssessment result = Evaluate(
            Signed("chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            $@"{LocalAppData}\Google\Chrome\User Data\Default\Login Data",
            $@"{RoamingAppData}\discord\Local Storage\leveldb\000003.log",
            @"C:\Users\x\.ssh\id_ed25519");

        Assert.Equal(ThreatVerdict.Intervene, result.Verdict);
        Assert.Equal(2, result.ForeignVaults.Count);
        Assert.DoesNotContain(VaultKind.Chrome, result.ForeignVaults);
    }

    [Fact]
    public void UnsignedBinaryFanningOutAcrossStoresScoresHighest()
    {
        ThreatAssessment result = Evaluate(
            new ProcessIdentity(4711, "svchost", $@"{LocalAppData}\Temp\svchost.exe",
                SignatureState.NotSigned, null, "chrome (1234)", Now),
            $@"{LocalAppData}\Google\Chrome\User Data\Local State",
            $@"{LocalAppData}\Google\Chrome\User Data\Default\Login Data",
            $@"{RoamingAppData}\discord\Local Storage\leveldb\000003.log",
            @"C:\Users\x\.ssh\id_rsa",
            $@"{RoamingAppData}\FileZilla\sitemanager.xml");

        Assert.Equal(190, result.Score);
        Assert.Equal(ThreatVerdict.Intervene, result.Verdict);
        Assert.Contains(result.Reasons, r => r.Code == ThreatReasonCode.UnsignedBinary);
        Assert.Contains(result.Reasons, r => r.Code == ThreatReasonCode.SuspiciousImageLocation);
    }

    [Fact]
    public void DecoyAccessAloneTriggersInterventionEvenForSignedBinaries()
    {
        ThreatAssessment result = Evaluate(
            Signed("python", @"C:\Python312\python.exe"),
            DecoyPath);

        Assert.Equal(100, result.Score);
        Assert.Equal(ThreatVerdict.Intervene, result.Verdict);
        Assert.Contains(result.Reasons, r => r.Code == ThreatReasonCode.DecoyAccessed);
        Assert.Empty(result.ForeignVaults);
    }

    [Fact]
    public void StoresOutsideTheWindowNoLongerCountTowardsFanOut()
    {
        var window = new ActivityWindow(4711, TimeSpan.FromSeconds(60));
        window.Record(AccessAt(Now, $@"{RoamingAppData}\discord\Local Storage\leveldb\000003.log"), VaultKind.Discord);
        window.Record(AccessAt(Now.AddSeconds(90), @"C:\Users\x\.ssh\id_rsa"), VaultKind.Ssh);

        ThreatAssessment result = _scorer.Evaluate(window, Signed("python", @"C:\Python312\python.exe"));

        Assert.Equal([VaultKind.Ssh], result.ForeignVaults);
    }

    private ThreatAssessment Evaluate(ProcessIdentity process, params string[] paths)
    {
        var window = new ActivityWindow(process.ProcessId, TimeSpan.FromSeconds(60));
        foreach (string path in paths)
        {
            window.Record(AccessAt(Now, path), _classifier.ClassifyPath(path));
        }

        return _scorer.Evaluate(window, process);
    }

    private static FileAccessEvent AccessAt(DateTimeOffset timestamp, string path) =>
        new(timestamp, 4711, @"C:\irrelevant.exe", path, @"DOMAIN\x");

    private static ProcessIdentity Signed(string name, string imagePath) =>
        new(4711, name, imagePath, SignatureState.Valid, "Test Signer", "explorer (1000)", Now);
}
