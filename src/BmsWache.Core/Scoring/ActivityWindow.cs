using BmsWache.Core.Classification;
using BmsWache.Core.Events;

namespace BmsWache.Core.Scoring;

/// <summary>
/// Sliding record of which credential stores a single process touched, and when.
/// </summary>
public sealed class ActivityWindow
{
    private readonly TimeSpan _duration;
    private readonly Dictionary<VaultKind, DateTimeOffset> _vaults = [];
    private readonly List<string> _paths = [];
    private readonly HashSet<string> _distinctPaths = new(StringComparer.OrdinalIgnoreCase);

    public ActivityWindow(int processId, TimeSpan duration)
    {
        ProcessId = processId;
        _duration = duration;
    }

    public int ProcessId { get; }

    public DateTimeOffset LastActivity { get; private set; }

    public IReadOnlyCollection<VaultKind> Vaults => _vaults.Keys;

    public IReadOnlyList<string> Paths => _paths;

    public void Record(in FileAccessEvent accessEvent, VaultKind vault)
    {
        Evict(accessEvent.Timestamp);

        _vaults[vault] = accessEvent.Timestamp;
        LastActivity = accessEvent.Timestamp;

        if (_distinctPaths.Add(accessEvent.ObjectPath))
        {
            _paths.Add(accessEvent.ObjectPath);
        }
    }

    public bool IsExpired(DateTimeOffset now) => now - LastActivity > _duration;

    private void Evict(DateTimeOffset now)
    {
        DateTimeOffset cutoff = now - _duration;

        List<VaultKind>? stale = null;
        foreach ((VaultKind kind, DateTimeOffset seen) in _vaults)
        {
            if (seen < cutoff)
            {
                (stale ??= []).Add(kind);
            }
        }

        if (stale is not null)
        {
            foreach (VaultKind kind in stale)
            {
                _vaults.Remove(kind);
            }
        }

        if (_vaults.Count == 0)
        {
            _paths.Clear();
            _distinctPaths.Clear();
        }
    }
}
