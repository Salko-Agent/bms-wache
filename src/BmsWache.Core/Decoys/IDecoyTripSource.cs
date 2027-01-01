namespace BmsWache.Core.Decoys;

// Call Release after handling Tripped to let the pending open finish.
public interface IDecoyTripSource : IDisposable
{
    event Action<string>? Tripped;

    int ArmedCount { get; }

    void Arm();

    void Release(string decoyPath);
}
