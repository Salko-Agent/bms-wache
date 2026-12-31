namespace BmsWache.Core.Processes;

public enum SignatureState
{
    Unknown = 0,
    Valid,
    Invalid,
    NotSigned,
}

public sealed record ProcessIdentity(
    int ProcessId,
    string Name,
    string? ImagePath,
    SignatureState Signature,
    string? Signer,
    string? ParentDescription,
    DateTimeOffset? StartTime)
{
    public static ProcessIdentity Unresolved(int processId) =>
        new(processId, string.Empty, null, SignatureState.Unknown, null, null, null);
}
