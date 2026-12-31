using System.IO;
using System.Runtime.CompilerServices;
using BmsWache.Core;
using BmsWache.Core.Classification;
using BmsWache.Core.Events;
using BmsWache.Core.Intervention;
using BmsWache.Core.Memory;
using BmsWache.Core.Network;
using BmsWache.Core.Processes;
using BmsWache.Core.Scoring;
using Xunit;

namespace BmsWache.Tests;

public sealed class WatchServiceTests
{
    private const string LocalAppData = @"C:\Users\x\AppData\Local";
    private const int ThiefPid = 4711;

    private static readonly DateTimeOffset Start = new(2026, 12, 31, 13, 0, 0, TimeSpan.Zero);

    private const string DecoyPath = @"C:\Users\x\AppData\Local\Vivaldi\User Data\Default\Login Data";

    [Fact]
    public async Task FanOutAcrossRealStoresNeverFreezes()
    {
        // The lesson from the live run: anti-virus, anti-cheat and Electron apps
        // all fan out across real stores. That must never trigger a measure — not
        // a freeze, not a kill, not a block.
        var controller = new RecordingController();
        var network = new RecordingNetwork();
        var source = new ScriptedSource(
            Access(Start, $@"{LocalAppData}\Google\Chrome\User Data\Default\Login Data"),
            Access(Start.AddMilliseconds(200), $@"C:\Users\x\.ssh\id_rsa"),
            Access(Start.AddMilliseconds(400), $@"C:\Users\x\AppData\Roaming\discord\Local Storage\leveldb\000003.log"));

        WatchService service = Build(source, controller, network);
        await service.RunAsync(CancellationToken.None);

        Assert.Empty(controller.Frozen);
        Assert.Empty(controller.Terminated);
        Assert.Empty(network.Blocked);
    }

    [Fact]
    public async Task DecoyHitFreezesAndBlocks()
    {
        var controller = new RecordingController();
        var network = new RecordingNetwork();
        var source = new ScriptedSource(Access(Start, DecoyPath));

        WatchService service = Build(source, controller, network, new string[] { DecoyPath });
        await service.RunAsync(CancellationToken.None);

        Assert.Contains(ThiefPid, controller.Frozen);
        Assert.NotEmpty(network.Blocked);
    }

    [Fact]
    public async Task DecoyHitAutoKillsWithoutAsking()
    {
        var controller = new RecordingController();
        var handler = new CountingHandler();
        var source = new ScriptedSource(Access(Start, DecoyPath));

        WatchService service = Build(
            source, controller, new RecordingNetwork(), new string[] { DecoyPath }, handler,
            new WatchServiceOptions { AutoKill = true, ProtectedProcesses = NoProtection });
        await service.RunAsync(CancellationToken.None);

        Assert.Contains(ThiefPid, controller.Terminated);
        Assert.Equal(0, handler.Asked);
    }

    [Fact]
    public async Task ProtectedProcessIsNeverKilledEvenOnDecoyHit()
    {
        // An anti-cheat or anti-virus that happens to read a decoy during a scan
        // must be logged, never killed.
        var controller = new RecordingController();
        var source = new ScriptedSource(
            Access(Start, DecoyPath, "EasyAntiCheat", @"C:\Program Files\EasyAntiCheat\EasyAntiCheat.exe"));

        var protectedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "EasyAntiCheat" };
        WatchService service = Build(
            source, controller, new RecordingNetwork(), new string[] { DecoyPath }, handler: null,
            new WatchServiceOptions { AutoKill = true, ProtectedProcesses = protectedSet });
        await service.RunAsync(CancellationToken.None);

        Assert.Empty(controller.Terminated);
        Assert.Empty(controller.Frozen);
    }

    [Fact]
    public async Task WatcherNeverKillsItself()
    {
        var controller = new RecordingController();
        var source = new ScriptedSource(
            Access(Start, DecoyPath, "BmsWache", @"C:\BMS\BmsWache.exe"));

        WatchService service = Build(
            source, controller, new RecordingNetwork(), new string[] { DecoyPath }, handler: null,
            new WatchServiceOptions { AutoKill = true });
        await service.RunAsync(CancellationToken.None);

        Assert.Empty(controller.Terminated);
    }

    private static readonly HashSet<string> NoProtection = new(StringComparer.OrdinalIgnoreCase);

    private static WatchService Build(
        ScriptedSource source,
        RecordingController controller,
        RecordingNetwork network,
        string[]? decoyPaths = null,
        IInterventionHandler? handler = null,
        WatchServiceOptions? options = null)
    {
        var classifier = new PathVaultClassifier(decoyPaths ?? []);
        var scoring = ScoringOptions.Default;

        return new WatchService(
            source,
            classifier,
            new ThreatScorer(classifier, scoring),
            new ActivityTracker(scoring.ObservationWindow),
            new StubInspector(),
            controller,
            new StubMemory(),
            network,
            handler ?? new AutoReleaseHandler(),
            options ?? new WatchServiceOptions { ProtectedProcesses = NoProtection });
    }

    private static FileAccessEvent Access(
        DateTimeOffset at,
        string path,
        string processName = "updater_svc",
        string imagePath = @"C:\Users\x\AppData\Local\Temp\updater_svc.exe") =>
        new(at, ThiefPid, imagePath, path, @"DOMAIN\x");

    private sealed class ScriptedSource(params FileAccessEvent[] events) : IFileAccessSource
    {
        public async IAsyncEnumerable<FileAccessEvent> ReadAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            foreach (FileAccessEvent accessEvent in events)
            {
                yield return accessEvent;
            }

            await Task.CompletedTask;
        }
    }

    private sealed class RecordingController : IProcessController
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

    private sealed class RecordingNetwork : INetworkGuard
    {
        public List<string> Blocked { get; } = [];

        public BlockResult BlockOutbound(string imagePath, string reason)
        {
            Blocked.Add(imagePath);
            return new BlockResult(true, "recording", null);
        }

        public bool RemoveBlock(string imagePath) => true;

        public IReadOnlyList<string> ListBlocks() => Blocked;
    }

    private sealed class CountingHandler : IInterventionHandler
    {
        public int Asked { get; private set; }

        public Task<InterventionDecision> AskAsync(InterventionRequest request, CancellationToken cancellationToken)
        {
            Asked++;
            return Task.FromResult(InterventionDecision.LeaveFrozen);
        }
    }

    private sealed class StubInspector : IProcessInspector
    {
        public ProcessIdentity Inspect(int processId, string? imagePathHint = null)
        {
            string name = Path.GetFileNameWithoutExtension(imagePathHint ?? string.Empty);
            bool fromTemp = imagePathHint?.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ?? false;

            return new ProcessIdentity(
                processId,
                name,
                imagePathHint,
                fromTemp ? SignatureState.NotSigned : SignatureState.Valid,
                null,
                "explorer (1000)",
                null);
        }
    }

    private sealed class StubMemory : IMemoryInspector
    {
        public MemoryReport Inspect(int processId) => MemoryReport.Inaccessible(processId);
    }

    private sealed class AutoReleaseHandler : IInterventionHandler
    {
        public Task<InterventionDecision> AskAsync(InterventionRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(InterventionDecision.LeaveFrozen);
    }
}
