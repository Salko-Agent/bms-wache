namespace BmsWache.Core.Memory;

public interface IMemoryInspector
{
    MemoryReport Inspect(int processId);
}
