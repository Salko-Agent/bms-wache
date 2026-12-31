using System.Diagnostics;
using BmsWache.Core.Native;

namespace BmsWache.Core.Processes;

public sealed class Win32ProcessController : IProcessController
{
    private const uint StatusSuccess = 0;

    public bool Freeze(int processId) =>
        WithHandle(processId, NativeMethods.ProcessSuspendResume,
            handle => NativeMethods.NtSuspendProcess(handle) == StatusSuccess);

    public bool Unfreeze(int processId) =>
        WithHandle(processId, NativeMethods.ProcessSuspendResume,
            handle => NativeMethods.NtResumeProcess(handle) == StatusSuccess);

    public bool Terminate(int processId)
    {
        try
        {
            using Process process = Process.GetProcessById(processId);
            process.Kill(entireProcessTree: true);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool WithHandle(int processId, uint access, Func<IntPtr, bool> action)
    {
        IntPtr handle = NativeMethods.OpenProcess(access, false, processId);
        if (handle == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            return action(handle);
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }
}
