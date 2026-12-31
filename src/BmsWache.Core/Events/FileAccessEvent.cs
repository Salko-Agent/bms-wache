namespace BmsWache.Core.Events;

public readonly record struct FileAccessEvent(
    DateTimeOffset Timestamp,
    int ProcessId,
    string ProcessImagePath,
    string ObjectPath,
    string SubjectAccount)
{
    public string ProcessName => Path.GetFileNameWithoutExtension(ProcessImagePath);
}
