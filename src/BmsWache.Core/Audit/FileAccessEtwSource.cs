using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace BmsWache.Core.Audit;

public sealed class FileAccessEtwSource : IOpenerResolver
{
    private const int MaxRecent = 2048;
    private const long AcceptEventsWithinMs = 3000;

    private readonly TraceEventSession? _session;
    private readonly ConcurrentQueue<Opening> _recent = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();

    public FileAccessEtwSource(string sessionName = "BMSWache-KernelFile")
    {
        if (TraceEventSession.IsElevated() != true)
        {
            return;
        }

        try
        {
            _session = new TraceEventSession(sessionName);
            _session.EnableKernelProvider(
                KernelTraceEventParser.Keywords.FileIOInit | KernelTraceEventParser.Keywords.FileIO);
            _session.Source.Kernel.FileIOCreate += OnCreate;

            var pump = new Thread(ProcessEvents) { IsBackground = true, Name = "BmsWache-Etw" };
            pump.Start();
        }
        catch (Exception)
        {
            // Without an ETW session, ResolveOpener returns null.
            _session?.Dispose();
            _session = null;
        }
    }

    public bool IsActive => _session is not null;

    public int? ResolveOpener(string targetPath, TimeSpan timeout)
    {
        if (_session is null)
        {
            return null;
        }

        string target = Strip(targetPath);
        long deadline = _clock.ElapsedMilliseconds + (long)timeout.TotalMilliseconds;

        do
        {
            long oldest = _clock.ElapsedMilliseconds - AcceptEventsWithinMs;
            int? match = null;
            long matchAt = long.MinValue;
            foreach (Opening opening in _recent)
            {
                if (opening.At >= oldest && opening.At > matchAt &&
                    string.Equals(opening.Path, target, StringComparison.Ordinal))
                {
                    match = opening.Pid;
                    matchAt = opening.At;
                }
            }

            if (match is not null)
            {
                return match;
            }

            Thread.Sleep(15);
        }
        while (_clock.ElapsedMilliseconds < deadline);

        return null;
    }

    public void Dispose() => _session?.Dispose();

    private void ProcessEvents()
    {
        try
        {
            _session?.Source.Process();
        }
        catch (Exception)
        {
            // Closing the session can interrupt the event loop.
        }
    }

    private void OnCreate(FileIOCreateTraceData data)
    {
        if (string.IsNullOrEmpty(data.FileName) || data.ProcessID <= 4)
        {
            return;
        }

        _recent.Enqueue(new Opening(Strip(data.FileName), data.ProcessID, _clock.ElapsedMilliseconds));
        while (_recent.Count > MaxRecent && _recent.TryDequeue(out _))
        {
        }
    }

    // Strip the volume prefix to match ETW paths with drive-letter paths.
    private static string Strip(string path)
    {
        string lower = path.Replace('/', '\\').ToLowerInvariant();

        if (lower.Length > 1 && lower[1] == ':')
        {
            return lower[2..];
        }

        const string volumePrefix = @"\device\harddiskvolume";
        if (lower.StartsWith(volumePrefix, StringComparison.Ordinal))
        {
            int index = volumePrefix.Length;
            while (index < lower.Length && char.IsDigit(lower[index]))
            {
                index++;
            }

            return lower[index..];
        }

        return lower;
    }

    private readonly record struct Opening(string Path, int Pid, long At);
}
