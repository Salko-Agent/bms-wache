namespace BmsWache.Core.Processes;

public interface IProcessInspector
{
    ProcessIdentity Inspect(int processId, string? imagePathHint = null);
}
