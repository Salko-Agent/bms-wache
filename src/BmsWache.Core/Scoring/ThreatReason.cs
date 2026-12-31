using BmsWache.Core.Classification;

namespace BmsWache.Core.Scoring;

public enum ThreatReasonCode
{
    DecoyAccessed,
    ProcessNeverReadsCredentials,
    ForeignVaultFanOut,
    EncryptionKeyWithPayload,
    UnsignedBinary,
    SuspiciousImageLocation,
}

public sealed record ThreatReason(
    ThreatReasonCode Code,
    int Points,
    IReadOnlyList<VaultKind> Vaults,
    string? Detail = null)
{
    public static ThreatReason Create(ThreatReasonCode code, int points, string? detail = null) =>
        new(code, points, Array.Empty<VaultKind>(), detail);

    public static ThreatReason Create(ThreatReasonCode code, int points, IReadOnlyList<VaultKind> vaults, string? detail = null) =>
        new(code, points, vaults, detail);
}
