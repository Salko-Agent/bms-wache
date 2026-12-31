namespace BmsWache.Core.Audit;

/// <summary>
/// Names the process that is opening a given path. An oplock break says a decoy
/// is being read but not by whom; this fills that gap fast enough to act while the
/// opener is still stalled.
/// </summary>
public interface IOpenerResolver : IDisposable
{
    bool IsActive { get; }

    int? ResolveOpener(string targetPath, TimeSpan timeout);
}
