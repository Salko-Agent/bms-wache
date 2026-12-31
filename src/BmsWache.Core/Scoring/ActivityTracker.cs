using BmsWache.Core.Classification;
using BmsWache.Core.Events;

namespace BmsWache.Core.Scoring;

public sealed class ActivityTracker
{
    private readonly TimeSpan _window;
    private readonly Dictionary<int, ActivityWindow> _windows = [];

    public ActivityTracker(TimeSpan window) => _window = window;

    public int TrackedProcesses => _windows.Count;

    public ActivityWindow Record(in FileAccessEvent accessEvent, VaultKind vault)
    {
        if (!_windows.TryGetValue(accessEvent.ProcessId, out ActivityWindow? window))
        {
            window = new ActivityWindow(accessEvent.ProcessId, _window);
            _windows[accessEvent.ProcessId] = window;
        }

        window.Record(accessEvent, vault);
        return window;
    }

    public void Forget(int processId) => _windows.Remove(processId);

    public int EvictExpired(DateTimeOffset now)
    {
        List<int>? expired = null;
        foreach ((int processId, ActivityWindow window) in _windows)
        {
            if (window.IsExpired(now))
            {
                (expired ??= []).Add(processId);
            }
        }

        if (expired is null)
        {
            return 0;
        }

        foreach (int processId in expired)
        {
            _windows.Remove(processId);
        }

        return expired.Count;
    }
}
