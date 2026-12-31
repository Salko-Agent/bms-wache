using System.Diagnostics;
using System.IO;
using BmsWache.Core.Classification;
using BmsWache.Core.Events;

namespace BmsWache.App;

/// <summary>
/// Measures the delay between touching a file and the corresponding audit record
/// arriving.
///
/// The access interval is varied deliberately. A previous PowerShell prototype
/// reported a latency that matched its own polling interval exactly — it was
/// measuring its own clock, not the log. Only a result that stays put across
/// different intervals is a real measurement.
/// </summary>
public static class LatencyBenchmark
{
    private static readonly int[] Intervals = [2000, 400, 50];

    public static async Task<int> RunAsync(IReadOnlyList<string> knownDecoys, CancellationToken cancellationToken)
    {
        string[] decoys = knownDecoys.Where(File.Exists).Take(5).ToArray();

        if (decoys.Length == 0)
        {
            Console.Error.WriteLine("Keine Koederdateien vorhanden. Zuerst 'BmsWache arm' ausfuehren.");
            return 1;
        }

        Console.WriteLine($"Koeder: {decoys.Length} Dateien");
        Console.WriteLine();

        var classifier = new PathVaultClassifier(knownDecoys);

        foreach (int interval in Intervals)
        {
            IReadOnlyList<double> samples = await MeasureAsync(decoys, interval, classifier, cancellationToken)
                .ConfigureAwait(false);

            if (samples.Count == 0)
            {
                Console.WriteLine($"Intervall {interval,5} ms  ->  keine Ereignisse angekommen");
                continue;
            }

            Console.WriteLine(
                $"Intervall {interval,5} ms  ->  Latenz min {samples.Min(),7:N0} / "
                + $"mittel {samples.Average(),7:N0} / max {samples.Max(),7:N0} ms   (n={samples.Count})");
        }

        Console.WriteLine();
        Console.WriteLine("Sinkt die Latenz mit dem Intervall, misst der Aufbau sich selbst.");
        Console.WriteLine("Bleibt sie stabil, ist es die echte Verzoegerung des Sicherheitsprotokolls.");
        return 0;
    }

    private static async Task<IReadOnlyList<double>> MeasureAsync(
        string[] decoys,
        int intervalMilliseconds,
        PathVaultClassifier classifier,
        CancellationToken cancellationToken)
    {
        var arrivals = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var samples = new List<double>();
        var stopwatch = Stopwatch.StartNew();

        using var source = new SecurityLogAccessSource();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        Task reader = Task.Run(async () =>
        {
            await foreach (FileAccessEvent accessEvent in source.ReadAsync(linked.Token).ConfigureAwait(false))
            {
                if (classifier.ClassifyPath(accessEvent.ObjectPath) != VaultKind.Decoy)
                {
                    continue;
                }

                string name = Path.GetFileName(accessEvent.ObjectPath);
                lock (arrivals)
                {
                    arrivals.TryAdd(name, stopwatch.ElapsedMilliseconds);
                }
            }
        }, linked.Token);

        await Task.Delay(2000, cancellationToken).ConfigureAwait(false);

        var departures = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (string decoy in decoys)
        {
            departures[Path.GetFileName(decoy)] = stopwatch.ElapsedMilliseconds;
            TouchFile(decoy);
            await Task.Delay(intervalMilliseconds, cancellationToken).ConfigureAwait(false);
        }

        await Task.Delay(8000, cancellationToken).ConfigureAwait(false);
        await linked.CancelAsync().ConfigureAwait(false);

        try
        {
            await reader.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        lock (arrivals)
        {
            foreach ((string name, long arrived) in arrivals)
            {
                if (departures.TryGetValue(name, out long departed) && arrived >= departed)
                {
                    samples.Add(arrived - departed);
                }
            }
        }

        return samples;
    }

    private static void TouchFile(string path)
    {
        using FileStream stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        stream.ReadByte();
    }
}
