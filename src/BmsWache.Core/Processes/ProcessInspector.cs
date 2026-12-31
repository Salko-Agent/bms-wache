using System.Collections.Concurrent;
using System.Diagnostics;
using BmsWache.Core.Native;

namespace BmsWache.Core.Processes;

public sealed class ProcessInspector : IProcessInspector
{
    private const int ProcessBasicInformationClass = 0;

    private readonly ConcurrentDictionary<string, (SignatureState State, string? Signer)> _signatureCache =
        new(StringComparer.OrdinalIgnoreCase);

    public ProcessIdentity Inspect(int processId, string? imagePathHint = null)
    {
        Process? process = null;
        try
        {
            process = Process.GetProcessById(processId);
        }
        catch (ArgumentException)
        {
            // Already gone; the audit record still carries the image path.
        }
        catch (InvalidOperationException)
        {
        }

        string? imagePath = ResolveImagePath(process, imagePathHint);
        (SignatureState signature, string? signer) = InspectSignature(imagePath);

        return new ProcessIdentity(
            processId,
            process?.ProcessName ?? NameFromPath(imagePath),
            imagePath,
            signature,
            signer,
            DescribeParent(processId),
            SafeStartTime(process));
    }

    private static string? ResolveImagePath(Process? process, string? hint)
    {
        if (process is not null)
        {
            try
            {
                string? path = process.MainModule?.FileName;
                if (!string.IsNullOrEmpty(path))
                {
                    return path;
                }
            }
            catch (Exception)
            {
                // Protected or cross-bitness process: fall through to the hint.
            }
        }

        return string.IsNullOrEmpty(hint) ? null : hint;
    }

    private (SignatureState State, string? Signer) InspectSignature(string? imagePath)
    {
        if (string.IsNullOrEmpty(imagePath) || !File.Exists(imagePath))
        {
            return (SignatureState.Unknown, null);
        }

        return _signatureCache.GetOrAdd(imagePath, static path => AuthenticodeVerifier.Verify(path));
    }

    private static string? DescribeParent(int processId)
    {
        IntPtr handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryInformation, false, processId);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            uint status = NativeMethods.NtQueryInformationProcess(
                handle,
                ProcessBasicInformationClass,
                out NativeMethods.ProcessBasicInformation information,
                System.Runtime.InteropServices.Marshal.SizeOf<NativeMethods.ProcessBasicInformation>(),
                out _);

            if (status != 0)
            {
                return null;
            }

            int parentId = information.InheritedFromUniqueProcessId.ToInt32();
            if (parentId <= 0)
            {
                return null;
            }

            try
            {
                using Process parent = Process.GetProcessById(parentId);
                return $"{parent.ProcessName} ({parentId})";
            }
            catch (ArgumentException)
            {
                return $"PID {parentId} (beendet)";
            }
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    private static DateTimeOffset? SafeStartTime(Process? process)
    {
        if (process is null)
        {
            return null;
        }

        try
        {
            return process.StartTime;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string NameFromPath(string? imagePath) =>
        string.IsNullOrEmpty(imagePath) ? string.Empty : Path.GetFileNameWithoutExtension(imagePath);
}
