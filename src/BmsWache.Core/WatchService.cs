using BmsWache.Core.Classification;
using BmsWache.Core.Events;
using BmsWache.Core.Intervention;
using BmsWache.Core.Memory;
using BmsWache.Core.Network;
using BmsWache.Core.Processes;
using BmsWache.Core.Scoring;

namespace BmsWache.Core;

public sealed record WatchServiceOptions
{
    /// <summary>Observe and record only; never suspend, block or kill a process.</summary>
    public bool ObserveOnly { get; init; }

    /// <summary>
    /// Terminate on a decoy hit instead of asking. Safe to automate because a
    /// decoy sits in an application that is not installed — no anti-virus, no
    /// anti-cheat, no backup tool and no normal program ever reads it. Only a
    /// thief enumerating credential paths does.
    /// </summary>
    public bool AutoKill { get; init; }

    /// <summary>
    /// Also score fan-out across the real credential stores. This is a suspicion
    /// signal with genuine false positives — anti-virus scans everything,
    /// anti-cheat reads registry and system files, Electron apps touch browser
    /// folders — so it is logged for forensics and NEVER drives an automatic
    /// kill or network block. Off by default to keep the event volume and the
    /// noise down.
    /// </summary>
    public bool LogFanOut { get; init; }

    /// <summary>Processes allowed to read foreign stores, e.g. backup and anti-virus.</summary>
    public IReadOnlySet<string> AllowedProcesses { get; init; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Processes that must never be frozen, blocked or killed — not even on a
    /// decoy hit. Anti-cheat, anti-virus, core system processes and the watcher
    /// itself. A decoy read by one of these is logged only; killing an anti-cheat
    /// mid-game or an anti-virus mid-scan is never acceptable.
    /// </summary>
    public IReadOnlySet<string> ProtectedProcesses { get; init; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase);
}

public sealed class WatchService
{
    private readonly IFileAccessSource _source;
    private readonly IVaultClassifier _classifier;
    private readonly ThreatScorer _scorer;
    private readonly ActivityTracker _tracker;
    private readonly IProcessInspector _inspector;
    private readonly IProcessController _controller;
    private readonly IMemoryInspector _memory;
    private readonly INetworkGuard _network;
    private readonly IInterventionHandler _intervention;
    private readonly WatchServiceOptions _options;
    private readonly HashSet<long> _warned = [];
    private readonly HashSet<long> _intervened = [];

    public WatchService(
        IFileAccessSource source,
        IVaultClassifier classifier,
        ThreatScorer scorer,
        ActivityTracker tracker,
        IProcessInspector inspector,
        IProcessController controller,
        IMemoryInspector memory,
        INetworkGuard network,
        IInterventionHandler intervention,
        WatchServiceOptions? options = null)
    {
        _source = source;
        _classifier = classifier;
        _scorer = scorer;
        _tracker = tracker;
        _inspector = inspector;
        _controller = controller;
        _memory = memory;
        _network = network;
        _intervention = intervention;
        _options = options ?? new WatchServiceOptions();
    }

    public event EventHandler<ThreatAssessment>? ThreatDetected;

    public event EventHandler<InterventionRequest>? InterventionStarted;

    public long ObservedEvents { get; private set; }

    public long ClassifiedEvents { get; private set; }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        await foreach (FileAccessEvent accessEvent in _source.ReadAsync(cancellationToken))
        {
            ObservedEvents++;

            VaultKind vault = _classifier.ClassifyPath(accessEvent.ObjectPath);
            if (vault is VaultKind.Unknown || accessEvent.ProcessId <= 4)
            {
                continue;
            }

            ClassifiedEvents++;

            ActivityWindow window = _tracker.Record(accessEvent, vault);
            await HandleAsync(window, accessEvent, cancellationToken).ConfigureAwait(false);

            _tracker.EvictExpired(accessEvent.Timestamp);
        }
    }

    private async Task HandleAsync(
        ActivityWindow window,
        FileAccessEvent accessEvent,
        CancellationToken cancellationToken)
    {
        ProcessIdentity process = _inspector.Inspect(accessEvent.ProcessId, accessEvent.ProcessImagePath);
        ThreatAssessment assessment = _scorer.Evaluate(window, process);

        if (assessment.Verdict is ThreatVerdict.Ignore)
        {
            return;
        }

        long fingerprint = Fingerprint(process);
        bool decoyHit = assessment.Reasons.Any(reason => reason.Code is ThreatReasonCode.DecoyAccessed);

        // Fan-out across the real stores is a suspicion signal, not proof. Anti-
        // virus, anti-cheat, backup tools and Electron apps all produce it
        // legitimately, so it never drives an automatic measure — at most a log
        // line for forensics, and only when explicitly enabled.
        if (!decoyHit)
        {
            if (_options.LogFanOut && _warned.Add(fingerprint))
            {
                ThreatDetected?.Invoke(this, assessment);
            }

            return;
        }

        // A decoy was read. Decoys live in applications that are not installed, so
        // nothing legitimate reaches them — this is the one false-positive-free
        // signal and the only one allowed to trigger a kill or a block.

        // Never touch anti-cheat, anti-virus, core system processes or the watcher
        // itself, even on a decoy hit. A real thief cannot carry one of these
        // identities together with a valid signature from their vendor.
        if (IsProtected(process))
        {
            if (_warned.Add(fingerprint))
            {
                ThreatDetected?.Invoke(this, assessment);
            }

            return;
        }

        if (_options.ObserveOnly)
        {
            if (_warned.Add(fingerprint))
            {
                ThreatDetected?.Invoke(this, assessment);
            }

            return;
        }

        if (!_intervened.Add(fingerprint))
        {
            return;
        }

        ThreatDetected?.Invoke(this, assessment);

        // Freeze first: fastest way to stop the current run. The firewall rule
        // follows regardless, because it outlives the process — a thief that
        // relaunches still cannot reach its drop server.
        bool suspended = _controller.Freeze(process.ProcessId);

        BlockResult? networkBlock = process.ImagePath is { Length: > 0 } imagePath
            ? _network.BlockOutbound(imagePath, $"Koederzugriff, {DateTimeOffset.Now:yyyy-MM-dd HH:mm}")
            : null;

        MemoryReport memory = suspended
            ? _memory.Inspect(process.ProcessId)
            : MemoryReport.Inaccessible(process.ProcessId);

        var request = new InterventionRequest(assessment, memory, suspended, networkBlock);
        InterventionStarted?.Invoke(this, request);

        if (_options.AutoKill)
        {
            _controller.Terminate(process.ProcessId);
            _tracker.Forget(process.ProcessId);
            return;
        }

        if (!suspended)
        {
            return;
        }

        InterventionDecision decision = await _intervention
            .AskAsync(request, cancellationToken)
            .ConfigureAwait(false);

        switch (decision)
        {
            case InterventionDecision.Terminate:
                _controller.Terminate(process.ProcessId);
                _tracker.Forget(process.ProcessId);
                // The firewall rule stays on purpose: if this really was a thief,
                // the next launch must not reach the network either.
                break;

            case InterventionDecision.Release:
                if (process.ImagePath is { Length: > 0 } releasedPath)
                {
                    _network.RemoveBlock(releasedPath);
                }

                _controller.Unfreeze(process.ProcessId);
                break;

            case InterventionDecision.LeaveFrozen:
                break;
        }
    }

    /// <summary>
    /// Processes that are never frozen, blocked or killed. Matched by name and,
    /// where relevant, by a valid signature, so a thief cannot borrow the name of
    /// an anti-cheat or anti-virus to gain immunity.
    /// </summary>
    private bool IsProtected(ProcessIdentity process)
    {
        if (string.Equals(process.Name, "BmsWache", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!_options.ProtectedProcesses.Contains(process.Name))
        {
            return false;
        }

        // A borrowed name is only trusted when the binary is actually signed.
        return process.Signature is SignatureState.Valid;
    }

    private static long Fingerprint(ProcessIdentity process) =>
        ((long)process.ProcessId << 32) ^ (process.StartTime?.Ticks.GetHashCode() ?? 0);
}
