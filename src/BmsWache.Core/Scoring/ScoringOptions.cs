namespace BmsWache.Core.Scoring;

public sealed record ScoringOptions
{
    public static ScoringOptions Default { get; } = new();

    public TimeSpan ObservationWindow { get; init; } = TimeSpan.FromSeconds(60);

    public int InterventionThreshold { get; init; } = 100;

    public int ReportingThreshold { get; init; } = 60;

    public int DecoyAccess { get; init; } = 100;

    public int NeverReadsCredentials { get; init; } = 100;

    // A password import can legitimately read another browser's store.
    public IReadOnlyList<int> FanOutPoints { get; init; } = [0, 45, 100, 120, 150];

    public int EncryptionKeyWithPayload { get; init; } = 40;

    public int UnsignedBinary { get; init; } = 25;

    public int SuspiciousImageLocation { get; init; } = 25;
}
