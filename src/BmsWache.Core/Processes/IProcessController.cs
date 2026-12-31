namespace BmsWache.Core.Processes;

public interface IProcessController
{
    /// <summary>Suspends every thread. The process keeps its memory for inspection.</summary>
    bool Freeze(int processId);

    bool Unfreeze(int processId);

    bool Terminate(int processId);
}
