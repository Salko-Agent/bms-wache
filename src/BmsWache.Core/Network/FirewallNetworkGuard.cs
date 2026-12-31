using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace BmsWache.Core.Network;

/// <summary>
/// Cuts a program off the network through Windows Firewall.
///
/// This is the second line of defence behind suspending the process: suspending
/// stops the current run, the firewall rule also stops the next one. Freezing can
/// fail — on a protected process, or when the thief restarts itself — and in that
/// case the data still cannot leave.
///
/// The rule targets the executable, not the process, so it applies before the
/// malware gets another chance to run.
/// </summary>
public sealed class FirewallNetworkGuard : INetworkGuard
{
    private const string RulePrefix = "BMS Wache Block";
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(10);

    public BlockResult BlockOutbound(string imagePath, string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(imagePath);

        string ruleName = RuleNameFor(imagePath);

        // "dir=out" only. Inbound is already blocked by default, and blocking
        // inbound here would mask that the outbound rule is what did the work.
        string arguments = $"advfirewall firewall add rule name=\"{ruleName}\" dir=out action=block "
            + $"program=\"{imagePath}\" enable=yes profile=any description=\"{Sanitise(reason)}\"";

        (bool ok, string? error) = RunNetsh(arguments);
        return new BlockResult(ok, ruleName, error);
    }

    public bool RemoveBlock(string imagePath)
    {
        string ruleName = RuleNameFor(imagePath);
        (bool ok, _) = RunNetsh($"advfirewall firewall delete rule name=\"{ruleName}\"");
        return ok;
    }

    public IReadOnlyList<string> ListBlocks()
    {
        (bool ok, string? output) = RunNetsh("advfirewall firewall show rule name=all dir=out", captureOutput: true);
        if (!ok || output is null)
        {
            return [];
        }

        return output
            .Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Where(line => line.Contains(RulePrefix, StringComparison.OrdinalIgnoreCase))
            .Select(line => line[(line.IndexOf(':', StringComparison.Ordinal) + 1)..].Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// Rule names must be unique and stable per executable; the path itself can
    /// exceed the name limit and contains characters netsh parses.
    /// </summary>
    private static string RuleNameFor(string imagePath)
    {
        byte[] digest = SHA256.HashData(Encoding.Unicode.GetBytes(imagePath.ToUpperInvariant()));
        string fingerprint = Convert.ToHexString(digest.AsSpan(0, 8));
        string name = Path.GetFileName(imagePath);

        return $"{RulePrefix} - {name} ({fingerprint})";
    }

    private static (bool Succeeded, string? Output) RunNetsh(string arguments, bool captureOutput = false)
    {
        var startInfo = new ProcessStartInfo("netsh.exe", arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        try
        {
            using Process? process = Process.Start(startInfo);
            if (process is null)
            {
                return (false, "netsh konnte nicht gestartet werden");
            }

            string output = process.StandardOutput.ReadToEnd();
            string error = process.StandardError.ReadToEnd();

            if (!process.WaitForExit(CommandTimeout))
            {
                process.Kill();
                return (false, "netsh hat nicht geantwortet");
            }

            bool ok = process.ExitCode == 0;
            return (ok, captureOutput ? output : ok ? null : $"{error.Trim()} {output.Trim()}".Trim());
        }
        catch (Exception exception)
        {
            return (false, exception.Message);
        }
    }

    private static string Sanitise(string value) =>
        value.Replace('"', '\'').Replace('\r', ' ').Replace('\n', ' ');
}
