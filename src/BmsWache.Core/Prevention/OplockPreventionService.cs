using BmsWache.Core.Audit;
using BmsWache.Core.Decoys;
using BmsWache.Core.Network;
using BmsWache.Core.Processes;

namespace BmsWache.Core.Prevention;

public sealed record PreventionOptions
{
    public bool ObserveOnly { get; init; }

    public bool AutoKill { get; init; } = true;

    // Limit how long the opener waits for ETW.
    public TimeSpan ResolveTimeout { get; init; } = TimeSpan.FromSeconds(1);

    public IReadOnlySet<string> ProtectedProcesses { get; init; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    // These exceptions require a valid signature.
    public IReadOnlySet<string> AllowedProcesses { get; init; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase);
}

public sealed record PreventionOutcome(
    ProcessIdentity Process,
    string DecoyPath,
    bool Immune,
    bool Suspended,
    bool Killed,
    BlockResult? Network,
    string Note);

public sealed class OplockPreventionService : IDisposable
{
    private readonly IDecoyTripSource _guard;
    private readonly IOpenerResolver _resolver;
    private readonly IProcessInspector _inspector;
    private readonly IProcessController _controller;
    private readonly INetworkGuard _network;
    private readonly PreventionOptions _options;
    private readonly HashSet<int> _handled = [];
    private readonly object _gate = new();

    public OplockPreventionService(
        IDecoyTripSource guard,
        IOpenerResolver resolver,
        IProcessInspector inspector,
        IProcessController controller,
        INetworkGuard network,
        PreventionOptions? options = null)
    {
        _guard = guard;
        _resolver = resolver;
        _inspector = inspector;
        _controller = controller;
        _network = network;
        _options = options ?? new PreventionOptions();
        _guard.Tripped += OnTripped;
    }

    public event EventHandler<PreventionOutcome>? Acted;

    public int ArmedDecoys => _guard.ArmedCount;

    public bool ResolverActive => _resolver.IsActive;

    public void Start() => _guard.Arm();

    private void OnTripped(string decoyPath)
    {
        try
        {
            Handle(decoyPath);
        }
        finally
        {
            _guard.Release(decoyPath);
        }
    }

    private void Handle(string decoyPath)
    {
        int? openerId = _resolver.ResolveOpener(decoyPath, _options.ResolveTimeout);
        if (openerId is null)
        {
            Report(new PreventionOutcome(
                ProcessIdentity.Unresolved(0), decoyPath, Immune: false, Suspended: false, Killed: false,
                Network: null, "Koeder gelesen, aber Oeffner-PID nicht ermittelt"));
            return;
        }

        ProcessIdentity process = _inspector.Inspect(openerId.Value);

        if (IsImmune(process))
        {
            Report(new PreventionOutcome(
                process, decoyPath, Immune: true, Suspended: false, Killed: false, Network: null,
                "immun: signierter, erlaubter Prozess - nur protokolliert"));
            return;
        }

        if (_options.ObserveOnly)
        {
            Report(new PreventionOutcome(
                process, decoyPath, Immune: false, Suspended: false, Killed: false, Network: null,
                "observe-only: erkannt, nicht eingegriffen"));
            return;
        }

        lock (_gate)
        {
            if (!_handled.Add(process.ProcessId))
            {
                return;
            }
        }

        bool suspended = _controller.Freeze(process.ProcessId);

        BlockResult? network = process.ImagePath is { Length: > 0 } imagePath
            ? _network.BlockOutbound(imagePath, $"Koederzugriff, {DateTimeOffset.Now:yyyy-MM-dd HH:mm}")
            : null;

        bool killed = _options.AutoKill && _controller.Terminate(process.ProcessId);

        Report(new PreventionOutcome(process, decoyPath, Immune: false, suspended, killed, network, "Koederzugriff, Ergebnis siehe Protokoll"));
    }

    private bool IsImmune(ProcessIdentity process)
    {
        if (process.ProcessId <= 4)
        {
            return true;
        }

        if (string.Equals(process.Name, "BmsWache", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        bool known = _options.ProtectedProcesses.Contains(process.Name)
            || _options.AllowedProcesses.Contains(process.Name);

        return known && process.Signature is SignatureState.Valid;
    }

    private void Report(PreventionOutcome outcome) => Acted?.Invoke(this, outcome);

    public void Dispose()
    {
        _guard.Tripped -= OnTripped;
        _guard.Dispose();
        _resolver.Dispose();
    }
}
