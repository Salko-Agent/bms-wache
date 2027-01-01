using System.Runtime.InteropServices;
using BmsWache.Core.Native;
using Microsoft.Win32.SafeHandles;

namespace BmsWache.Core.Decoys;

internal sealed record OwnedFile(string Path, uint Volume, ulong FileId, ulong Created);

internal static partial class FileOwnership
{
    private const uint DeleteAccess = 0x00010000;
    private const uint OpenReparsePoint = 0x00200000;
    private const int FileDispositionInfo = 4;

    // Each FILETIME occupies two DWORDs.
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoByHandle
    {
        internal uint Attributes;
        internal uint CreatedLow;
        internal uint CreatedHigh;
        internal uint AccessLow;
        internal uint AccessHigh;
        internal uint WriteLow;
        internal uint WriteHigh;
        internal uint Volume;
        internal uint SizeHigh;
        internal uint SizeLow;
        internal uint Links;
        internal uint IndexHigh;
        internal uint IndexLow;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial int GetFileInformationByHandle(SafeFileHandle file, out FileInfoByHandle info);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial int SetFileInformationByHandle(
        SafeFileHandle file, int infoClass, in byte deleteFile, uint length);

    internal static bool IsPlainPath(string path)
    {
        if (!System.IO.Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return false;
        }

        // Check the parent directories for links too.
        for (string? item = path; item is not null; item = System.IO.Path.GetDirectoryName(item))
        {
            try
            {
                if ((File.GetAttributes(item) & FileAttributes.ReparsePoint) != 0)
                {
                    return false;
                }
            }
            catch (FileNotFoundException)
            {
            }
            catch (DirectoryNotFoundException)
            {
            }
        }

        return true;
    }

    internal static OwnedFile Identify(string path, SafeFileHandle handle)
    {
        if (GetFileInformationByHandle(handle, out FileInfoByHandle info) == 0 ||
            info.Links != 1 ||
            (info.Attributes & (uint)(FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
        {
            throw new IOException("Keine eindeutige Dateizuordnung.");
        }

        ulong index = ((ulong)info.IndexHigh << 32) | info.IndexLow;
        ulong created = ((ulong)info.CreatedHigh << 32) | info.CreatedLow;
        if (index == 0 || created == 0)
        {
            throw new IOException("Dateikennung fehlt.");
        }

        return new OwnedFile(path, info.Volume, index, created);
    }

    // Check and delete through one handle in case the path gets reused.
    internal static bool Verify(DecoyFile file, OwnedFile owner, bool remove)
    {
        if (file.Path != owner.Path || !IsPlainPath(file.Path))
        {
            return false;
        }

        uint access = NativeMethods.GenericRead | (remove ? DeleteAccess : 0u);
        using var handle = new SafeFileHandle(NativeMethods.CreateFile(
            file.Path, access, 0, IntPtr.Zero, NativeMethods.OpenExisting,
            OpenReparsePoint, IntPtr.Zero), ownsHandle: true);
        if (handle.IsInvalid || Identify(file.Path, handle) != owner)
        {
            return false;
        }

        byte[] expected = DecoyInstaller.Generate(file);
        if (expected.Length == 0 || RandomAccess.GetLength(handle) != expected.Length)
        {
            return false;
        }

        Span<byte> buffer = stackalloc byte[4096];
        int offset = 0;
        while (offset < expected.Length)
        {
            int read = RandomAccess.Read(handle, buffer[..Math.Min(buffer.Length, expected.Length - offset)], offset);
            if (read == 0 || !buffer[..read].SequenceEqual(expected.AsSpan(offset, read)))
            {
                return false;
            }

            offset += read;
        }

        byte delete = 1;
        return !remove || SetFileInformationByHandle(handle, FileDispositionInfo, in delete, 1) != 0;
    }
}
