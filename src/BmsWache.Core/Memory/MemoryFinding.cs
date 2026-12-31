namespace BmsWache.Core.Memory;

public enum MemoryRegionKind
{
    Private,
    MappedWithoutFile,
}

public sealed record UnbackedRegion(
    ulong BaseAddress,
    long SizeBytes,
    string Protection,
    MemoryRegionKind Kind,
    bool ContainsPortableExecutableHeader);

public sealed record AlteredExport(
    string Module,
    string Function,
    string Purpose,
    string Pattern,
    string ObservedBytes,
    string ExpectedBytes);

public sealed record MemoryReport(
    int ProcessId,
    bool Accessible,
    IReadOnlyList<UnbackedRegion> UnbackedRegions,
    IReadOnlyList<AlteredExport> AlteredExports)
{
    public static MemoryReport Inaccessible(int processId) => new(processId, false, [], []);

    public long UnbackedBytes => UnbackedRegions.Sum(region => region.SizeBytes);

    public bool HasHardEvidence =>
        AlteredExports.Count > 0 || UnbackedRegions.Any(region => region.ContainsPortableExecutableHeader);
}
