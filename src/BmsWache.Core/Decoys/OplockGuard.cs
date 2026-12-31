using System.Runtime.InteropServices;
using BmsWache.Core.Native;

namespace BmsWache.Core.Decoys;

/// <summary>
/// Places a read+write+handle oplock (FSCTL_REQUEST_OPLOCK) on every decoy. Such
/// an oplock breaks the instant another process opens the file for reading, and —
/// unlike an audit event, which only arrives after the read has happened — it
/// holds that opener inside its own CreateFile call until this guard lets go.
///
/// That hold is the whole point: it turns a post-hoc notification into a window in
/// which the watcher can suspend the thief before a single byte is read. No kernel
/// driver is involved; the oplock is a documented Win32 facility.
///
/// The guard keeps one read-only handle per decoy open with full sharing. Only
/// files nothing legitimate ever opens are guarded (decoys in non-installed apps
/// and unregistered honeypot profiles), so the open handle never interferes with
/// normal work.
/// </summary>
public sealed class OplockGuard : IDecoyTripSource
{
    private const uint FsctlRequestOplock = 0x00090240;
    private const uint OplockLevelReadWriteHandle = 0x1 | 0x2 | 0x4;
    private const uint RequestOplockInputFlagRequest = 0x1;
    private const int InputBufferSize = 16;
    private const int OutputBufferSize = 48;
    private const int OverlappedSize = 32;
    private const int OverlappedEventOffset = 24;   // HANDLE hEvent, x64 OVERLAPPED layout

    private readonly List<Entry> _entries;
    private readonly object _gate = new();
    private bool _disposed;

    public OplockGuard(IEnumerable<string> decoyPaths)
    {
        ArgumentNullException.ThrowIfNull(decoyPaths);
        _entries = decoyPaths.Select(path => new Entry(path)).ToList();
    }

    public event Action<string>? Tripped;

    public int ArmedCount
    {
        get
        {
            lock (_gate)
            {
                return _entries.Count(entry => entry.Armed);
            }
        }
    }

    public void Arm()
    {
        lock (_gate)
        {
            foreach (Entry entry in _entries)
            {
                TryArm(entry);
            }
        }
    }

    public void Release(string decoyPath)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            Entry? entry = _entries.Find(candidate =>
                string.Equals(candidate.Path, decoyPath, StringComparison.OrdinalIgnoreCase));
            if (entry is null)
            {
                return;
            }

            // Closing the handle releases the stalled opener; re-arming immediately
            // restores the trap for the next attempt.
            CloseHandle(entry);
            TryArm(entry);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (Entry entry in _entries)
            {
                entry.Registration?.Unregister(null);
                entry.Registration = null;
                CloseHandle(entry);
                entry.Dispose();
            }
        }
    }

    private void TryArm(Entry entry)
    {
        if (!File.Exists(entry.Path))
        {
            entry.Armed = false;
            return;
        }

        // Read-only, full sharing: a write-caching oplock still breaks on a foreign
        // read without the holder owning write access, and holding no write access
        // means a thief copying the decoy with FILE_SHARE_READ is trapped by the
        // oplock rather than bounced with a sharing violation it could shrug off.
        entry.Handle = NativeMethods.CreateFile(
            entry.Path,
            NativeMethods.GenericRead,
            NativeMethods.FileShareRead | NativeMethods.FileShareWrite | NativeMethods.FileShareDelete,
            IntPtr.Zero,
            NativeMethods.OpenExisting,
            NativeMethods.FileFlagOverlapped,
            IntPtr.Zero);

        if (entry.Handle == NativeMethods.InvalidHandleValue)
        {
            entry.Handle = IntPtr.Zero;
            entry.Armed = false;
            return;
        }

        entry.EnsureBuffers();
        entry.Signal!.Reset();

        for (int offset = 0; offset < OverlappedSize; offset++)
        {
            Marshal.WriteByte(entry.Overlapped, offset, 0);
        }

        Marshal.WriteIntPtr(entry.Overlapped, OverlappedEventOffset, entry.Signal.SafeWaitHandle.DangerousGetHandle());

        Marshal.WriteInt16(entry.Input, 0, 1);                                   // StructureVersion
        Marshal.WriteInt16(entry.Input, 2, InputBufferSize);                     // StructureLength
        Marshal.WriteInt32(entry.Input, 4, (int)OplockLevelReadWriteHandle);     // RequestedOplockLevel
        Marshal.WriteInt32(entry.Input, 8, (int)RequestOplockInputFlagRequest);  // Flags
        Marshal.WriteInt32(entry.Input, 12, 0);

        bool completed = NativeMethods.DeviceIoControl(
            entry.Handle, FsctlRequestOplock,
            entry.Input, InputBufferSize, entry.Output, OutputBufferSize, out _, entry.Overlapped);

        if (!completed && Marshal.GetLastWin32Error() != NativeMethods.ErrorIoPending)
        {
            CloseHandle(entry);
            entry.Armed = false;
            return;
        }

        entry.Registration = ThreadPool.RegisterWaitForSingleObject(
            entry.Signal, (_, _) => OnBreak(entry), null, Timeout.Infinite, executeOnlyOnce: true);
        entry.Armed = true;
    }

    private void OnBreak(Entry entry)
    {
        lock (_gate)
        {
            entry.Registration = null;
            if (_disposed || !entry.Armed)
            {
                return;
            }
        }

        Tripped?.Invoke(entry.Path);
    }

    private static void CloseHandle(Entry entry)
    {
        if (entry.Handle != IntPtr.Zero)
        {
            NativeMethods.CloseHandle(entry.Handle);
            entry.Handle = IntPtr.Zero;
        }

        entry.Armed = false;
    }

    private sealed class Entry(string path) : IDisposable
    {
        public string Path { get; } = path;

        public IntPtr Handle { get; set; }

        public bool Armed { get; set; }

        public ManualResetEvent? Signal { get; private set; }

        public IntPtr Input { get; private set; }

        public IntPtr Output { get; private set; }

        public IntPtr Overlapped { get; private set; }

        public RegisteredWaitHandle? Registration { get; set; }

        public void EnsureBuffers()
        {
            Signal ??= new ManualResetEvent(false);
            if (Input == IntPtr.Zero)
            {
                Input = Marshal.AllocHGlobal(InputBufferSize);
            }

            if (Output == IntPtr.Zero)
            {
                Output = Marshal.AllocHGlobal(OutputBufferSize);
            }

            if (Overlapped == IntPtr.Zero)
            {
                Overlapped = Marshal.AllocHGlobal(OverlappedSize);
            }
        }

        public void Dispose()
        {
            Signal?.Dispose();
            Signal = null;
            if (Input != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(Input);
                Input = IntPtr.Zero;
            }

            if (Output != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(Output);
                Output = IntPtr.Zero;
            }

            if (Overlapped != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(Overlapped);
                Overlapped = IntPtr.Zero;
            }
        }
    }
}
