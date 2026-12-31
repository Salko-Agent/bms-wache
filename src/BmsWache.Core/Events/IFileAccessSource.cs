namespace BmsWache.Core.Events;

public interface IFileAccessSource
{
    IAsyncEnumerable<FileAccessEvent> ReadAsync(CancellationToken cancellationToken);
}
