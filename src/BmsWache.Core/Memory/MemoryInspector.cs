using System.Diagnostics;
using System.Runtime.InteropServices;
using BmsWache.Core.Native;

namespace BmsWache.Core.Memory;

/// <summary>
/// Looks for code that has no file behind it.
///
/// Legitimate code is mapped from an image on disk (MEM_IMAGE). Injected code is
/// written into freshly committed memory and then made executable, leaving
/// MEM_PRIVATE regions with an execute protection — the trace nearly every
/// injection technique leaves regardless of how well it is otherwise disguised.
///
/// JIT compilers produce the same pattern legitimately, so the result is evidence
/// only in combination with other signals, or when the process has no JIT at all.
/// </summary>
public sealed class MemoryInspector : IMemoryInspector
{
    private const int HeaderProbeBytes = 2;
    private const int ExportProbeBytes = 16;
    private const long UserModeCeiling = 0x7FFFFFFFFFFF;
    private const int RegionCeiling = 200_000;

    private static readonly (string Module, string Function, string Purpose)[] GuardedExports =
    [
        ("amsi.dll", "AmsiScanBuffer", "Malware-Pruefung (AMSI)"),
        ("ntdll.dll", "EtwEventWrite", "Windows-Telemetrie (ETW)"),
    ];

    private readonly long _minimumRegionBytes;

    public MemoryInspector(long minimumRegionBytes = 4 * 1024) =>
        _minimumRegionBytes = minimumRegionBytes;

    public MemoryReport Inspect(int processId)
    {
        IntPtr handle = NativeMethods.OpenProcess(
            NativeMethods.ProcessQueryInformation | NativeMethods.ProcessVmRead, false, processId);

        if (handle == IntPtr.Zero)
        {
            return MemoryReport.Inaccessible(processId);
        }

        try
        {
            return new MemoryReport(
                processId,
                Accessible: true,
                ScanUnbackedRegions(handle),
                ScanAlteredExports(handle, processId));
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    private List<UnbackedRegion> ScanUnbackedRegions(IntPtr handle)
    {
        var findings = new List<UnbackedRegion>();
        var structureSize = (IntPtr)Marshal.SizeOf<NativeMethods.MemoryBasicInformation>();
        long address = 0;

        for (int step = 0; step < RegionCeiling && address < UserModeCeiling; step++)
        {
            if (NativeMethods.VirtualQueryEx(handle, checked((IntPtr)address), out NativeMethods.MemoryBasicInformation region, structureSize) == IntPtr.Zero)
            {
                break;
            }

            long next = region.BaseAddress.ToInt64() + region.RegionSize.ToInt64();
            if (next <= address)
            {
                break;
            }

            address = next;

            if (region.State != NativeMethods.MemCommit)
            {
                continue;
            }

            string? protection = DescribeProtection(region.Protect);
            if (protection is null)
            {
                continue;
            }

            MemoryRegionKind? kind = region.Type switch
            {
                NativeMethods.MemPrivate => MemoryRegionKind.Private,
                NativeMethods.MemMapped when !HasMappedFile(handle, region.BaseAddress) => MemoryRegionKind.MappedWithoutFile,
                _ => null,
            };

            if (kind is null || region.RegionSize.ToInt64() < _minimumRegionBytes)
            {
                continue;
            }

            findings.Add(new UnbackedRegion(
                (ulong)region.BaseAddress.ToInt64(),
                region.RegionSize.ToInt64(),
                protection,
                kind.Value,
                HasPortableExecutableHeader(handle, region.BaseAddress)));
        }

        return findings;
    }

    private static List<AlteredExport> ScanAlteredExports(IntPtr handle, int processId)
    {
        var findings = new List<AlteredExport>();

        Process process;
        try
        {
            process = Process.GetProcessById(processId);
        }
        catch (Exception)
        {
            return findings;
        }

        using (process)
        {
            foreach ((string module, string function, string purpose) in GuardedExports)
            {
                ProcessModule? loaded = FindModule(process, module);
                if (loaded is null)
                {
                    continue;
                }

                IntPtr localModule = NativeMethods.GetModuleHandle(module);
                if (localModule == IntPtr.Zero)
                {
                    localModule = NativeMethods.LoadLibrary(module);
                }

                if (localModule == IntPtr.Zero)
                {
                    continue;
                }

                IntPtr localFunction = NativeMethods.GetProcAddress(localModule, function);
                if (localFunction == IntPtr.Zero)
                {
                    continue;
                }

                long relativeAddress = localFunction.ToInt64() - localModule.ToInt64();
                IntPtr remoteFunction = checked((IntPtr)(loaded.BaseAddress.ToInt64() + relativeAddress));

                byte[] observed = new byte[ExportProbeBytes];
                if (!NativeMethods.ReadProcessMemory(handle, remoteFunction, observed, ExportProbeBytes, out _))
                {
                    continue;
                }

                byte[] expected = new byte[ExportProbeBytes];
                Marshal.Copy(localFunction, expected, 0, ExportProbeBytes);

                if (observed.AsSpan().SequenceEqual(expected))
                {
                    continue;
                }

                findings.Add(new AlteredExport(
                    module,
                    function,
                    purpose,
                    DescribePatch(observed),
                    Format(observed),
                    Format(expected)));
            }
        }

        return findings;
    }

    private static ProcessModule? FindModule(Process process, string moduleName)
    {
        try
        {
            foreach (ProcessModule module in process.Modules)
            {
                if (string.Equals(module.ModuleName, moduleName, StringComparison.OrdinalIgnoreCase))
                {
                    return module;
                }
            }
        }
        catch (Exception)
        {
            // Module list is unavailable for protected or cross-bitness processes.
        }

        return null;
    }

    private static string DescribePatch(byte[] bytes) => bytes switch
    {
        [0xE9, ..] => "Sprung (jmp) am Funktionsanfang",
        [0xFF, 0x25, ..] => "indirekter Sprung am Funktionsanfang",
        [0xC3, ..] => "sofortiges ret - Funktion ist wirkungslos",
        [0x31, 0xC0, 0xC3, ..] => "gibt immer 0 zurueck (= sauber)",
        [0xB8, _, _, _, _, 0xC3, ..] => "gibt immer einen festen Wert zurueck",
        _ => "weicht ab, Muster unbekannt",
    };

    private static string? DescribeProtection(uint protect) => (protect & NativeMethods.PageProtectionMask) switch
    {
        NativeMethods.PageExecute => "EXECUTE",
        NativeMethods.PageExecuteRead => "EXECUTE_READ",
        NativeMethods.PageExecuteReadWrite => "EXECUTE_READWRITE",
        NativeMethods.PageExecuteWriteCopy => "EXECUTE_WRITECOPY",
        _ => null,
    };

    private static bool HasMappedFile(IntPtr handle, IntPtr address)
    {
        char[] buffer = new char[1024];
        return NativeMethods.GetMappedFileName(handle, address, buffer, (uint)buffer.Length) > 0;
    }

    private static bool HasPortableExecutableHeader(IntPtr handle, IntPtr address)
    {
        byte[] header = new byte[HeaderProbeBytes];
        return NativeMethods.ReadProcessMemory(handle, address, header, HeaderProbeBytes, out _)
            && header is [0x4D, 0x5A];
    }

    private static string Format(byte[] bytes) => Convert.ToHexString(bytes.AsSpan(0, 8));
}
