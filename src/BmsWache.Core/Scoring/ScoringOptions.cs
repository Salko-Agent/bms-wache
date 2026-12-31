namespace BmsWache.Core.Scoring;

public sealed record ScoringOptions
{
    public static ScoringOptions Default { get; } = new();

    public TimeSpan ObservationWindow { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Score at or above which a process is suspended and the user is asked.</summary>
    public int InterventionThreshold { get; init; } = 100;

    /// <summary>Score at or above which a finding is recorded without intervening.</summary>
    public int ReportingThreshold { get; init; } = 60;

    public int DecoyAccess { get; init; } = 100;

    public int NeverReadsCredentials { get; init; } = 100;

    /// <summary>
    /// Points by number of foreign vaults touched, indexed by count. A single
    /// foreign vault stays below the intervention threshold on purpose: importing
    /// passwords from one browser into another is legitimate and does occur.
    /// </summary>
    public IReadOnlyList<int> FanOutPoints { get; init; } = [0, 45, 100, 120, 150];

    public int EncryptionKeyWithPayload { get; init; } = 40;

    public int UnsignedBinary { get; init; } = 25;

    public int SuspiciousImageLocation { get; init; } = 25;
}
