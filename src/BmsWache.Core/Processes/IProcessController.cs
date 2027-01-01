namespace BmsWache.Core.Processes;

public interface IProcessController
{
    bool Freeze(int processId);

    bool Unfreeze(int processId);

    bool Terminate(int processId);
}
