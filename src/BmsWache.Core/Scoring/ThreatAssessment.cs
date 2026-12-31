using BmsWache.Core.Classification;
using BmsWache.Core.Processes;

namespace BmsWache.Core.Scoring;

public enum ThreatVerdict
{
    Ignore,
    Report,
    Intervene,
}

public sealed record ThreatAssessment(
    ProcessIdentity Process,
    int Score,
    ThreatVerdict Verdict,
    IReadOnlyList<ThreatReason> Reasons,
    IReadOnlyList<VaultKind> ForeignVaults,
    IReadOnlyList<string> Paths)
{
    public static ThreatAssessment Ignored(ProcessIdentity process) =>
        new(process, 0, ThreatVerdict.Ignore, [], [], []);
}
