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
    public bool ObserveOnly { get; init; }

    public bool AutoKill { get; init; }

    public bool LogFanOut { get; init; }

    public IReadOnlySet<string> AllowedProcesses { get; init; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase);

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

        // Backups and virus scans can read several stores too.
        if (!decoyHit)
        {
            if (_options.LogFanOut && _warned.Add(fingerprint))
            {
                ThreatDetected?.Invoke(this, assessment);
            }

            return;
        }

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
                // Keep the firewall rule while the process is suspended.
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

        return process.Signature is SignatureState.Valid;
    }

    private static long Fingerprint(ProcessIdentity process) =>
        ((long)process.ProcessId << 32) ^ (process.StartTime?.Ticks.GetHashCode() ?? 0);
}
