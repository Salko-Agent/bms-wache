namespace BmsWache.Core.Audit;

// An oplock break doesn't tell us which process opened the file.
public interface IOpenerResolver : IDisposable
{
    bool IsActive { get; }

    int? ResolveOpener(string targetPath, TimeSpan timeout);
}
