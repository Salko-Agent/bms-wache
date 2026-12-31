using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using BmsWache.Core.Native;

namespace BmsWache.Core.Processes;

/// <summary>
/// Verifies a binary's signature the way Windows itself does, covering both
/// embedded signatures and security catalogs.
/// </summary>
public static class AuthenticodeVerifier
{
    private const int TrustOk = 0;
    private const int TrustProviderUnknown = unchecked((int)0x800B0001);
    private const int SubjectFormUnknown = unchecked((int)0x800B0003);
    private const int SubjectNotTrusted = unchecked((int)0x800B0004);
    private const int NoSignature = unchecked((int)0x800B0100);
    private const int UntrustedRoot = unchecked((int)0x800B0109);

    public static (SignatureState State, string? Signer) Verify(string filePath)
    {
        SignatureState state = VerifyTrust(filePath);
        return (state, state is SignatureState.NotSigned ? null : ReadSignerName(filePath));
    }

    private static SignatureState VerifyTrust(string filePath)
    {
        IntPtr pathHandle = Marshal.StringToHGlobalUni(filePath);
        IntPtr fileInfoHandle = IntPtr.Zero;

        try
        {
            var fileInfo = new NativeMethods.WintrustFileInfo
            {
                StructSize = (uint)Marshal.SizeOf<NativeMethods.WintrustFileInfo>(),
                FilePath = pathHandle,
            };

            fileInfoHandle = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMethods.WintrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoHandle, false);

            var data = new NativeMethods.WintrustData
            {
                StructSize = (uint)Marshal.SizeOf<NativeMethods.WintrustData>(),
                UiChoice = NativeMethods.WtdUiNone,
                RevocationChecks = NativeMethods.WtdRevokeNone,
                UnionChoice = NativeMethods.WtdChoiceFile,
                FileInfo = fileInfoHandle,
                StateAction = NativeMethods.WtdStateActionVerify,
                ProviderFlags = NativeMethods.WtdCacheOnlyUrlRetrieval,
            };

            Guid action = NativeMethods.GenericVerifyV2;
            int result = NativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            data.StateAction = NativeMethods.WtdStateActionClose;
            NativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            return result switch
            {
                TrustOk => SignatureState.Valid,
                NoSignature or SubjectFormUnknown or TrustProviderUnknown => SignatureState.NotSigned,
                SubjectNotTrusted or UntrustedRoot => SignatureState.Invalid,
                _ => SignatureState.Invalid,
            };
        }
        finally
        {
            if (fileInfoHandle != IntPtr.Zero)
            {
                Marshal.DestroyStructure<NativeMethods.WintrustFileInfo>(fileInfoHandle);
                Marshal.FreeHGlobal(fileInfoHandle);
            }

            Marshal.FreeHGlobal(pathHandle);
        }
    }

    private static string? ReadSignerName(string filePath)
    {
        try
        {
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
            return ExtractCommonName(certificate.Subject);
        }
        catch (Exception)
        {
            // Catalog-signed files carry no embedded certificate to read a name from.
            return null;
        }
    }

    private static string ExtractCommonName(string subject)
    {
        ReadOnlySpan<char> span = subject.AsSpan();
        int start = span.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
        if (start < 0)
        {
            return subject;
        }

        span = span[(start + 3)..];
        int end = span.IndexOf(',');
        return (end < 0 ? span : span[..end]).Trim('"').ToString();
    }
}
