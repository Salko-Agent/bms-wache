using System.Runtime.InteropServices;

namespace BmsWache.App;

/// <summary>
/// The app is a WinExe so the tray daemon shows no console window. The CLI verbs
/// still need visible output, so they attach to the console of the process that
/// launched them (the calling PowerShell or cmd).
/// </summary>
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
