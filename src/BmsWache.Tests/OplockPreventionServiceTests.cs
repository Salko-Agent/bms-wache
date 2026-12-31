using BmsWache.Core.Audit;
using BmsWache.Core.Decoys;
using BmsWache.Core.Network;
using BmsWache.Core.Prevention;
using BmsWache.Core.Processes;
using Xunit;

namespace BmsWache.Tests;

public sealed class OplockPreventionServiceTests
{
    private const string DecoyPath = @"C:\Users\x\AppData\Local\Google\Chrome\User Data\Profile 88\Login Data";

    [Fact]
    public void UnsignedOpenerIsFrozenBlockedAndKilled()
    {
        var harness = new Harness();
        harness.Resolver.Pid = 4321;
        harness.Inspector.Identity = Identity(4321, "StealerSim", SignatureState.Unknown, @"C:\temp\StealerSim.exe");

        PreventionOutcome outcome = harness.Trip();

        Assert.False(outcome.Immune);
        Assert.Contains(4321, harness.Controller.Frozen);
        Assert.Contains(4321, harness.Controller.Terminated);
        Assert.Contains(@"C:\temp\StealerSim.exe", harness.Network.Blocked);
    }

    [Fact]
    public void SignedAntiVirusIsNeverTouched()
    {
        var harness = new Harness();
        harness.Resolver.Pid = 100;
        harness.Inspector.Identity = Identity(100, "MsMpEng", SignatureState.Valid, @"C:\pf\MsMpEng.exe");

        PreventionOutcome outcome = harness.Trip();

        Assert.True(outcome.Immune);
        Assert.Empty(harness.Controller.Frozen);
        Assert.Empty(harness.Controller.Terminated);
        Assert.Empty(harness.Network.Blocked);
    }

    [Fact]
    public void SignedAllowedProgramBrushingADecoyIsLoggedNotKilled()
    {
        // The exact earlier incident: a signed, legitimate app read something and
        // was torn apart. It must now be immune.
        var harness = new Harness();
        harness.Resolver.Pid = 200;
        harness.Inspector.Identity = Identity(200, "claude", SignatureState.Valid, @"C:\claude\claude.exe");

        PreventionOutcome outcome = harness.Trip();

        Assert.True(outcome.Immune);
        Assert.Empty(harness.Controller.Frozen);
    }

    [Fact]
    public void BorrowedAntiVirusNameWithoutSignatureIsNotImmune()
    {
        var harness = new Harness();
        harness.Resolver.Pid = 300;
        harness.Inspector.Identity = Identity(300, "MsMpEng", SignatureState.NotSigned, @"C:\temp\MsMpEng.exe");

        PreventionOutcome outcome = harness.Trip();

        Assert.False(outcome.Immune);
        Assert.Contains(300, harness.Controller.Frozen);
    }

    [Fact]
    public void ObserveOnlyRecordsButDoesNotAct()
    {
        var harness = new Harness(new PreventionOptions { ObserveOnly = true });
        harness.Resolver.Pid = 500;
        harness.Inspector.Identity = Identity(500, "StealerSim", SignatureState.Unknown, @"C:\temp\StealerSim.exe");

        PreventionOutcome outcome = harness.Trip();

        Assert.False(outcome.Immune);
        Assert.Empty(harness.Controller.Frozen);
        Assert.Empty(harness.Network.Blocked);
    }

    [Fact]
    public void UnresolvedOpenerIsReportedWithoutAction()
    {
        var harness = new Harness();
        harness.Resolver.Pid = null;

        PreventionOutcome outcome = harness.Trip();

        Assert.False(outcome.Immune);
        Assert.Empty(harness.Controller.Frozen);
        Assert.Equal(0, outcome.Process.ProcessId);
    }

    [Fact]
    public void TheDecoyIsAlwaysReleasedAfterAHit()
    {
        var harness = new Harness();
        harness.Resolver.Pid = 4321;
        harness.Inspector.Identity = Identity(4321, "StealerSim", SignatureState.Unknown, @"C:\temp\StealerSim.exe");

        harness.Trip();

        Assert.Contains(DecoyPath, harness.Guard.Released);
    }

    [Fact]
    public void TheSameProcessIsBlockedOnlyOnce()
    {
        var harness = new Harness();
        harness.Resolver.Pid = 4321;
        harness.Inspector.Identity = Identity(4321, "StealerSim", SignatureState.Unknown, @"C:\temp\StealerSim.exe");

        harness.Trip();
        harness.Controller.Terminated.Clear();
        harness.Trip();

        Assert.Empty(harness.Controller.Terminated);
    }

    private static ProcessIdentity Identity(int pid, string name, SignatureState signature, string path) =>
        new(pid, name, path, signature, null, null, null);

    private sealed class Harness
    {
        public Harness(PreventionOptions? options = null)
        {
            Service = new OplockPreventionService(
                Guard, Resolver, Inspector, Controller, Network,
                options ?? new PreventionOptions
                {
                    AutoKill = true,
                    ProtectedProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "MsMpEng" },
                    AllowedProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "claude" },
                });
            Service.Acted += (_, outcome) => Last = outcome;
        }

        public FakeTripSource Guard { get; } = new();

        public FakeResolver Resolver { get; } = new();

        public FakeInspector Inspector { get; } = new();

        public FakeController Controller { get; } = new();

        public FakeNetwork Network { get; } = new();

        public OplockPreventionService Service { get; }

        public PreventionOutcome? Last { get; private set; }

        public PreventionOutcome Trip()
        {
            Guard.Trip(DecoyPath);
            return Last!;
        }
    }

    private sealed class FakeTripSource : IDecoyTripSource
    {
        public List<string> Released { get; } = [];

        public int ArmedCount { get; private set; }

        public event Action<string>? Tripped;

        public void Arm() => ArmedCount = 1;

        public void Release(string decoyPath) => Released.Add(decoyPath);

        public void Trip(string path) => Tripped?.Invoke(path);

        public void Dispose()
        {
        }
    }

    private sealed class FakeResolver : IOpenerResolver
    {
        public int? Pid { get; set; }

        public bool IsActive => true;

        public int? ResolveOpener(string targetPath, TimeSpan timeout) => Pid;

        public void Dispose()
        {
        }
    }

    private sealed class FakeInspector : IProcessInspector
    {
        public ProcessIdentity Identity { get; set; } = ProcessIdentity.Unresolved(0);

        public ProcessIdentity Inspect(int processId, string? imagePathHint = null) => Identity;
    }

    private sealed class FakeController : IProcessController
    {
        public List<int> Frozen { get; } = [];

        public List<int> Terminated { get; } = [];

        public bool Freeze(int processId)
        {
            Frozen.Add(processId);
            return true;
        }

        public bool Unfreeze(int processId) => true;

        public bool Terminate(int processId)
        {
            Terminated.Add(processId);
            return true;
        }
    }

    private sealed class FakeNetwork : INetworkGuard
    {
        public List<string> Blocked { get; } = [];

        public BlockResult BlockOutbound(string imagePath, string reason)
        {
            Blocked.Add(imagePath);
            return new BlockResult(true, "rule", null);
        }

        public bool RemoveBlock(string imagePath) => true;

        public IReadOnlyList<string> ListBlocks() => [];
    }
}
