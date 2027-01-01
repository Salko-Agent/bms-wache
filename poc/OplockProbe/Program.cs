using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using static Native;

// Two measurements decide whether a driver-free, synchronous decoy guard is real:
//
//   1. Does a read+write+handle oplock STALL a foreign reader until the holder
//      reacts? (Proven earlier: yes, the opener is held.)
//   2. Does the Kernel-File ETW "Create" event carry the opener's PID and arrive
//      WHILE the opener is still stalled? Without that the holder knows a read is
//      happening but not whom to suspend, and the oplock is only a notification.
//
// The holder waits HoldMs after the break before releasing. If an ETW Create for
// the probe file arrives between the break and the release, the PID is available
// inside the stall window and the guard can suspend the opener before it reads.

const int HoldMs = 3000;
const uint FSCTL_REQUEST_OPLOCK = 0x00090240;
const uint GENERIC_READ = 0x80000000;
const uint GENERIC_WRITE = 0x40000000;
const uint FILE_SHARE_READ = 0x1, FILE_SHARE_WRITE = 0x2, FILE_SHARE_DELETE = 0x4;
const uint OPEN_EXISTING = 3;
const uint FILE_FLAG_OVERLAPPED = 0x40000000;
const int ERROR_IO_PENDING = 997;

const ushort OPLOCK_VERSION = 1;
const uint OPLOCK_LEVEL_CACHE_READ = 0x1, OPLOCK_LEVEL_CACHE_WRITE = 0x4, OPLOCK_LEVEL_CACHE_HANDLE = 0x2;
const uint REQUEST_OPLOCK_INPUT_FLAG_REQUEST = 0x1;

// Keep the sample with its report. Never replace or delete a path in a shared temp folder.
string runDirectory = Directory.CreateTempSubdirectory("BmsOplockProbe-").FullName;
Console.WriteLine($"Messdatei und Bericht: {runDirectory}");
string path = Path.Combine(runDirectory, $"oplock_probe_{Guid.NewGuid():N}.bin");
using (var sample = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
{
    sample.Write(new byte[64 * 1024]);
}
string probeName = Path.GetFileName(path);
var clock = Stopwatch.StartNew();

var report = new System.Text.StringBuilder();
void Line(string s = "") { Console.WriteLine(s); report.AppendLine(s); }
string reportPath = Path.Combine(runDirectory, "oplock_probe_result.txt");
void SaveReport()
{
    using var output = new StreamWriter(new FileStream(reportPath, FileMode.CreateNew, FileAccess.Write, FileShare.None));
    output.Write(report.ToString());
}

var etwHits = new List<(long AtMs, int Pid, string File)>();
TraceEventSession? session = null;
if (TraceEventSession.IsElevated() == true)
{
    session = new TraceEventSession("BmsOplockProbeKernel");
    session.EnableKernelProvider(
        KernelTraceEventParser.Keywords.FileIOInit | KernelTraceEventParser.Keywords.FileIO);
    session.Source.Kernel.FileIOCreate += data =>
    {
        if (data.FileName is not null &&
            data.FileName.Contains(probeName, StringComparison.OrdinalIgnoreCase))
        {
            lock (etwHits)
            {
                etwHits.Add((clock.ElapsedMilliseconds, data.ProcessID, data.FileName));
            }
        }
    };
    _ = Task.Run(() => session.Source.Process());
    Thread.Sleep(800);   // the real-time session needs a moment to start delivering
}
else
{
    Line("HINWEIS: nicht elevated - ETW-Messung uebersprungen (Kernel-Session braucht Admin).");
}

using var armed = new ManualResetEventSlim(false);
long breakAtMs = -1, releaseAtMs = -1;
string holderError = "";

var holder = new Thread(() =>
{
    SafeFileHandleRaw h = CreateFile(path, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, IntPtr.Zero,
        OPEN_EXISTING, FILE_FLAG_OVERLAPPED, IntPtr.Zero);
    if (h.Value == new IntPtr(-1))
    {
        holderError = $"CreateFile(holder) fehlgeschlagen: {Marshal.GetLastWin32Error()}";
        armed.Set();
        return;
    }

    IntPtr inBuf = Marshal.AllocHGlobal(16);
    IntPtr outBuf = Marshal.AllocHGlobal(32);
    Marshal.WriteInt16(inBuf, 0, (short)OPLOCK_VERSION);
    Marshal.WriteInt16(inBuf, 2, 16);
    Marshal.WriteInt32(inBuf, 4, (int)(OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_WRITE | OPLOCK_LEVEL_CACHE_HANDLE));
    Marshal.WriteInt32(inBuf, 8, (int)REQUEST_OPLOCK_INPUT_FLAG_REQUEST);
    Marshal.WriteInt32(inBuf, 12, 0);

    IntPtr evt = CreateEvent(IntPtr.Zero, bManualReset: true, bInitialState: false, IntPtr.Zero);
    var ov = new NativeOverlapped { EventHandle = evt };

    bool ok = DeviceIoControl(h.Value, FSCTL_REQUEST_OPLOCK, inBuf, 16, outBuf, 32, out _, ref ov);
    int err = Marshal.GetLastWin32Error();
    if (!ok && err != ERROR_IO_PENDING)
    {
        holderError = $"DeviceIoControl(FSCTL_REQUEST_OPLOCK) fehlgeschlagen: {err}";
        CloseHandle(h.Value);
        armed.Set();
        return;
    }

    armed.Set();
    WaitForSingleObject(evt, 0xFFFFFFFF);
    breakAtMs = clock.ElapsedMilliseconds;

    Thread.Sleep(HoldMs);
    releaseAtMs = clock.ElapsedMilliseconds;
    CloseHandle(h.Value);
    CloseHandle(evt);
    Marshal.FreeHGlobal(inBuf);
    Marshal.FreeHGlobal(outBuf);
})
{ IsBackground = true };

holder.Start();
armed.Wait();

if (holderError.Length > 0)
{
    Line(holderError);
    session?.Dispose();
    SaveReport();
    return;
}

Thread.Sleep(50);

var sw = Stopwatch.StartNew();
SafeFileHandleRaw r = CreateFile(path, GENERIC_READ,
    FILE_SHARE_READ, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
long openDoneMs = sw.ElapsedMilliseconds;

string readResult;
if (r.Value == new IntPtr(-1))
{
    readResult = $"CreateFile(attacker) abgewiesen: Win32-Fehler {Marshal.GetLastWin32Error()}";
}
else
{
    byte[] buffer = new byte[4096];
    bool read = ReadFile(r.Value, buffer, (uint)buffer.Length, out uint got, IntPtr.Zero);
    readResult = read ? $"{got} Byte gelesen" : $"ReadFile fehlgeschlagen: {Marshal.GetLastWin32Error()}";
    CloseHandle(r.Value);
}

holder.Join(HoldMs + 2000);
Thread.Sleep(1200);   // drain remaining ETW buffers
session?.Dispose();

Line($"Halte-Dauer (simuliert):      {HoldMs} ms");
Line($"Oplock-Break bei:             {breakAtMs} ms");
Line($"Angreifer-CreateFile dauerte: {openDoneMs} ms");
Line($"Oplock freigegeben bei:       {releaseAtMs} ms");
Line($"Angreifer-Ergebnis:           {readResult}");
Line();

lock (etwHits)
{
    if (etwHits.Count == 0)
    {
        Line("ETW: kein Create-Event fuer die Probe-Datei gesehen.");
    }
    foreach ((long atMs, int pid, string file) in etwHits)
    {
        string phase = breakAtMs >= 0 && atMs >= breakAtMs && atMs < releaseAtMs ? "WAEHREND des Stalls" : "ausserhalb des Stalls";
        Line($"ETW Create @ {atMs} ms  PID {pid}  [{phase}]  {file}");
    }

    bool pidInStall = etwHits.Exists(e => breakAtMs >= 0 && e.AtMs >= breakAtMs && e.AtMs < releaseAtMs);
    Line();
    Line(openDoneMs >= HoldMs - 100 && pidInStall
        ? "ERGEBNIS: Oplock haelt synchron UND die PID kommt im Stall-Fenster. Guard ist baubar."
        : openDoneMs >= HoldMs - 100
            ? "ERGEBNIS: Oplock haelt synchron, aber keine PID im Stall-Fenster -> PID-Quelle neu denken."
            : "ERGEBNIS: Oplock hielt NICHT synchron.");
}

SaveReport();

readonly struct SafeFileHandleRaw
{
    public readonly IntPtr Value;
    public SafeFileHandleRaw(IntPtr value) => Value = value;
}

static partial class Native
{
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateFileW")]
    public static extern SafeFileHandleRaw CreateFile(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool DeviceIoControl(IntPtr device, uint code, IntPtr inBuf, uint inSize,
        IntPtr outBuf, uint outSize, out uint returned, ref NativeOverlapped overlapped);

    [DllImport("kernel32", SetLastError = true)]
    public static extern IntPtr CreateEvent(IntPtr attributes, bool bManualReset, bool bInitialState, IntPtr name);

    [DllImport("kernel32", SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr handle, uint ms);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool ReadFile(IntPtr file, byte[] buffer, uint toRead, out uint read, IntPtr overlapped);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);
}
