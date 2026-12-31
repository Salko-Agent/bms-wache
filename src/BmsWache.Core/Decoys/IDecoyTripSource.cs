namespace BmsWache.Core.Decoys;

/// <summary>
/// Holds a synchronous lock on each decoy so that a foreign read is stalled —
/// not merely reported — until the watcher has reacted. <see cref="Tripped"/>
/// fires while the opener is still blocked; the handler must call
/// <see cref="Release"/> for that path once it has acted, which lets the opener
/// continue and re-arms the decoy for the next attempt.
/// </summary>
public interface IDecoyTripSource : IDisposable
{
    event Action<string>? Tripped;

    int ArmedCount { get; }

    void Arm();

    void Release(string decoyPath);
}
