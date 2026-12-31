using System.Collections.Frozen;
using BmsWache.Core.Classification;
using BmsWache.Core.Processes;

namespace BmsWache.Core.Scoring;

/// <summary>
/// Scores a process by behaviour rather than identity.
///
/// The load-bearing signal is fan-out: every application reads its own data, so
/// a process touching several foreign credential stores within one window has no
/// legitimate reason to do so. Evasion techniques (AMSI patching, ETW blinding,
/// direct syscalls) do not help against this, because opening the files is the
/// objective and cannot be skipped.
/// </summary>
public sealed class ThreatScorer
{
    private static readonly FrozenSet<string> NeverReadsCredentials = new[]
    {
        "explorer", "svchost", "rundll32", "regsvr32", "mshta", "wscript",
        "cscript", "notepad", "dllhost", "taskhostw", "sihost", "certutil",
        "bitsadmin", "conhost", "winlogon", "spoolsv", "ctfmon",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly string[] SuspiciousDirectories =
    [
        @"\Temp\", @"\Downloads\", @"\ProgramData\", @"\Users\Public\",
    ];

    private static readonly string[] EncryptionKeyFiles = ["Local State", "key4.db"];

    private static readonly string[] PayloadFiles = ["Login Data", "Cookies", "logins.json"];

    private readonly IVaultClassifier _classifier;
    private readonly ScoringOptions _options;

    public ThreatScorer(IVaultClassifier classifier, ScoringOptions? options = null)
    {
        _classifier = classifier;
        _options = options ?? ScoringOptions.Default;
    }

    public ThreatAssessment Evaluate(ActivityWindow window, ProcessIdentity process)
    {
        ArgumentNullException.ThrowIfNull(window);
        ArgumentNullException.ThrowIfNull(process);

        VaultKind owned = _classifier.ClassifyOwner(process.Name);
        bool decoyTouched = window.Vaults.Contains(VaultKind.Decoy);

        VaultKind[] foreignVaults = window.Vaults
            .Where(vault => vault is not (VaultKind.Decoy or VaultKind.Unknown) && vault != owned)
            .ToArray();

        var reasons = new List<ThreatReason>();
        int score = 0;

        if (decoyTouched)
        {
            score += _options.DecoyAccess;
            reasons.Add(ThreatReason.Create(ThreatReasonCode.DecoyAccessed, _options.DecoyAccess));
        }

        bool neverReads = NeverReadsCredentials.Contains(process.Name);
        if (neverReads && foreignVaults.Length > 0)
        {
            score += _options.NeverReadsCredentials;
            reasons.Add(ThreatReason.Create(
                ThreatReasonCode.ProcessNeverReadsCredentials, _options.NeverReadsCredentials, foreignVaults));
        }
        else if (foreignVaults.Length > 0)
        {
            int points = FanOutPoints(foreignVaults.Length);
            score += points;
            reasons.Add(ThreatReason.Create(ThreatReasonCode.ForeignVaultFanOut, points, foreignVaults));
        }

        if (foreignVaults.Length > 0)
        {
            score += AddEncryptionKeyReason(window, reasons);
            score += AddProcessOriginReasons(process, reasons);
        }

        ThreatVerdict verdict = score >= _options.InterventionThreshold
            ? ThreatVerdict.Intervene
            : score >= _options.ReportingThreshold
                ? ThreatVerdict.Report
                : ThreatVerdict.Ignore;

        return new ThreatAssessment(process, score, verdict, reasons, foreignVaults, window.Paths);
    }

    private int FanOutPoints(int foreignVaultCount)
    {
        IReadOnlyList<int> table = _options.FanOutPoints;
        return foreignVaultCount < table.Count ? table[foreignVaultCount] : table[^1];
    }

    private int AddEncryptionKeyReason(ActivityWindow window, List<ThreatReason> reasons)
    {
        bool hasKey = window.Paths.Any(path => ContainsAny(path, EncryptionKeyFiles));
        bool hasPayload = window.Paths.Any(path => ContainsAny(path, PayloadFiles));

        if (!hasKey || !hasPayload)
        {
            return 0;
        }

        reasons.Add(ThreatReason.Create(
            ThreatReasonCode.EncryptionKeyWithPayload, _options.EncryptionKeyWithPayload));
        return _options.EncryptionKeyWithPayload;
    }

    private int AddProcessOriginReasons(ProcessIdentity process, List<ThreatReason> reasons)
    {
        int points = 0;

        if (process.Signature != SignatureState.Valid)
        {
            points += _options.UnsignedBinary;
            reasons.Add(ThreatReason.Create(
                ThreatReasonCode.UnsignedBinary, _options.UnsignedBinary, process.Signature.ToString()));
        }

        if (process.ImagePath is { Length: > 0 } imagePath && ContainsAny(imagePath, SuspiciousDirectories))
        {
            points += _options.SuspiciousImageLocation;
            reasons.Add(ThreatReason.Create(
                ThreatReasonCode.SuspiciousImageLocation,
                _options.SuspiciousImageLocation,
                Path.GetDirectoryName(imagePath)));
        }

        return points;
    }

    private static bool ContainsAny(string value, string[] fragments)
    {
        foreach (string fragment in fragments)
        {
            if (value.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
