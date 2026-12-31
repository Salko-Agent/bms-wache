using System.Diagnostics.Eventing.Reader;
using System.Runtime.CompilerServices;
using System.Threading.Channels;

namespace BmsWache.Core.Events;

/// <summary>
/// Streams Windows object-access audit records (event 4663) from the Security log.
/// Requires the "Object Access / File System" audit subcategory to be enabled and
/// the caller to hold SeSecurityPrivilege.
/// </summary>
public sealed class SecurityLogAccessSource : IFileAccessSource, IDisposable
{
    private const int ObjectAccessEventId = 4663;

    // Field order of the 4663 EventData block. Reading by index avoids
    // materialising the record as XML, which dominates per-event cost.
    private const int SubjectUserNameIndex = 1;
    private const int SubjectDomainNameIndex = 2;
    private const int ObjectNameIndex = 6;
    private const int ProcessIdIndex = 10;
    private const int ProcessNameIndex = 11;
    private const int MinimumFieldCount = 12;

    private readonly Channel<FileAccessEvent> _channel;
    private readonly EventLogWatcher _watcher;
    private bool _disposed;

    public SecurityLogAccessSource(int capacity = 8192)
    {
        _channel = Channel.CreateBounded<FileAccessEvent>(new BoundedChannelOptions(capacity)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = true,
        });

        var query = new EventLogQuery("Security", PathType.LogName, $"*[System[(EventID={ObjectAccessEventId})]]");
        _watcher = new EventLogWatcher(query);
        _watcher.EventRecordWritten += OnEventRecordWritten;
    }

    public long DroppedEvents { get; private set; }

    public async IAsyncEnumerable<FileAccessEvent> ReadAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        _watcher.Enabled = true;

        try
        {
            await foreach (FileAccessEvent accessEvent in _channel.Reader.ReadAllAsync(cancellationToken))
            {
                yield return accessEvent;
            }
        }
        finally
        {
            _watcher.Enabled = false;
        }
    }

    private void OnEventRecordWritten(object? sender, EventRecordWrittenEventArgs args)
    {
        EventRecord? record = args.EventRecord;
        if (record is null)
        {
            return;
        }

        using (record)
        {
            if (!TryMap(record, out FileAccessEvent accessEvent))
            {
                return;
            }

            if (!_channel.Writer.TryWrite(accessEvent))
            {
                DroppedEvents++;
            }
        }
    }

    private static bool TryMap(EventRecord record, out FileAccessEvent accessEvent)
    {
        accessEvent = default;

        IList<EventProperty> properties = record.Properties;
        if (properties.Count < MinimumFieldCount)
        {
            return false;
        }

        if (properties[ObjectNameIndex].Value is not string objectPath || objectPath.Length == 0)
        {
            return false;
        }

        accessEvent = new FileAccessEvent(
            record.TimeCreated ?? DateTime.Now,
            ToProcessId(properties[ProcessIdIndex].Value),
            properties[ProcessNameIndex].Value as string ?? string.Empty,
            objectPath,
            FormatAccount(
                properties[SubjectDomainNameIndex].Value as string,
                properties[SubjectUserNameIndex].Value as string));

        return true;
    }

    /// <summary>
    /// The rendered message and the XML both show the process id as hex ("0x1eb0"),
    /// but EventRecord.Properties hands it over already decoded as an integer. The
    /// declared type varies by field, so both shapes are accepted.
    /// </summary>
    internal static int ToProcessId(object? value) => value switch
    {
        null => 0,
        uint unsigned => (int)unsigned,
        int signed => signed,
        ulong unsignedLong => (int)unsignedLong,
        long signedLong => (int)signedLong,
        string text => ParseHexProcessId(text),
        _ => 0,
    };

    private static int ParseHexProcessId(string value)
    {
        ReadOnlySpan<char> digits = value.AsSpan().Trim();
        if (digits.IsEmpty)
        {
            return 0;
        }

        if (digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            digits = digits[2..];
        }

        return int.TryParse(digits, System.Globalization.NumberStyles.HexNumber, null, out int processId)
            ? processId
            : 0;
    }

    private static string FormatAccount(string? domain, string? user) =>
        string.IsNullOrEmpty(domain) ? user ?? string.Empty : $"{domain}\\{user}";

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _watcher.EventRecordWritten -= OnEventRecordWritten;
        _watcher.Enabled = false;
        _watcher.Dispose();
        _channel.Writer.TryComplete();
    }
}
