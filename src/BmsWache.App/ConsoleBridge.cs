using System.Runtime.InteropServices;

namespace BmsWache.App;

// Tray mode has no console. CLI commands reuse the caller's console.
internal static partial class ConsoleBridge
{
    private const int AttachParentProcess = -1;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AttachConsole(int processId);

    public static void AttachToParent()
    {
        if (AttachConsole(AttachParentProcess))
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
        }
    }
}
