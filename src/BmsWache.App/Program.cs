using System.IO;
using System.Security.Principal;
using BmsWache.App.Intervention;
using BmsWache.Core;
using BmsWache.Core.Audit;
using BmsWache.Core.Classification;
using BmsWache.Core.Decoys;
using BmsWache.Core.Events;
using BmsWache.Core.Intervention;
using BmsWache.Core.Memory;
using BmsWache.Core.Network;
using BmsWache.Core.Processes;
using BmsWache.Core.Scoring;

namespace BmsWache.App;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        string command = args.Length > 0 ? args[0].ToLowerInvariant() : "watch";

        // The default `watch` runs as a silent tray app with no console. Every
        // other verb (and `watch --console`) attaches to the caller's console so
        // its output is visible.
        bool trayMode = command == "watch" && !args.Contains("--console", StringComparer.OrdinalIgnoreCase);

        // File ownership must not change underneath a running watcher.
        if ((command is "watch" or "arm" or "disarm" or "benchmark") && !AcquireSingleInstance(trayMode))
        {
            return 1;
        }

        try
        {
            return Execute(args, command, trayMode);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            string message = "Koederstatus nicht sicher lesbar oder speicherbar: " + ex.Message;
            if (trayMode)
            {
                System.Windows.Forms.MessageBox.Show(message, "BMS Wache");
            }
            else
            {
                Console.Error.WriteLine(message);
            }

            return 1;
        }
    }

    private static int Execute(string[] args, string command, bool trayMode)
    {
        if (trayMode)
        {
            return RunTray();
        }

        ConsoleBridge.AttachToParent();

        if (!IsElevated())
        {
            Console.Error.WriteLine("Administratorrechte erforderlich: das Sicherheitsprotokoll zu lesen, "
                + "fremde Prozesse einzufrieren und Firewallregeln zu setzen geht nicht ohne.");
            return 2;
        }

        using var cancellation = new CancellationTokenSource();
        Console.CancelKeyPress += (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cancellation.Cancel();
        };

        try
        {
            return command switch
            {
                "arm" => Arm(args),
                "disarm" => Disarm(),
                "watch" => WatchAsync(args, cancellation.Token).GetAwaiter().GetResult(),
                "benchmark" => BenchmarkAsync(cancellation.Token).GetAwaiter().GetResult(),
                "inspect" => Inspect(args),
                "blocks" => ListBlocks(),
                "unblock" => Unblock(args),
                _ => Usage(),
            };
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
    }

    private static Mutex? _singleInstance;

    private static bool AcquireSingleInstance(bool trayMode)
    {
        _singleInstance = new Mutex(initiallyOwned: true, @"Global\BmsWacheWatcher", out bool created);
        if (created)
        {
            return true;
        }

        _singleInstance.Dispose();
        _singleInstance = null;

        const string message = "BMS Wache ist aktiv. Bitte zuerst die Wache im Infobereich beenden.";
        if (trayMode)
        {
            System.Windows.Forms.MessageBox.Show(message, "BMS Wache",
                System.Windows.Forms.MessageBoxButtons.OK, System.Windows.Forms.MessageBoxIcon.Information);
        }
        else
        {
            Console.Error.WriteLine(message);
        }

        return false;
    }

    private static int RunTray()
    {
        if (!IsElevated())
        {
            System.Windows.Forms.MessageBox.Show(
                "BMS Wache braucht Administratorrechte, um das Sicherheitsprotokoll zu lesen "
                + "und Prozesse zu stoppen. Bitte als Administrator starten.",
                "BMS Wache",
                System.Windows.Forms.MessageBoxButtons.OK,
                System.Windows.Forms.MessageBoxIcon.Warning);
            return 2;
        }

        IReadOnlyList<string> decoys = Store().Load();
        if (decoys.Count == 0)
        {
            System.Windows.Forms.MessageBox.Show(
                "Keine Koeder hinterlegt. Bitte zuerst 'BmsWache arm' als Administrator ausfuehren.",
                "BMS Wache",
                System.Windows.Forms.MessageBoxButtons.OK,
                System.Windows.Forms.MessageBoxIcon.Warning);
            return 1;
        }

        System.Windows.Forms.Application.EnableVisualStyles();
        System.Windows.Forms.Application.Run(new Tray.TrayApplication(decoys));
        return 0;
    }

    private static int Arm(string[] args)
    {
        int placed = PlaceDecoys();

        // Fan-out monitoring over the real stores is opt-in. By default only the
        // decoys are audited, so the watcher stays idle until one is touched —
        // no per-access overhead during gaming or normal work, and no 4663 flood.
        int audited = 0;
        if (args.Contains("--with-fanout", StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine("Hinweis: Audits echter Speicher bleiben nach disarm aktiv.");
            audited = AuditRealStores();
        }

        Console.WriteLine();
        Console.WriteLine($"{placed} verifizierte Koeder"
            + (audited > 0 ? $", {audited} echte Speicher fuer Faecher-Log ueberwacht." : "."));
        Console.WriteLine("Reaktion nur auf verifizierte Koeder. Fehlalarme sind moeglich.");
        return placed > 0 ? 0 : 1;
    }

    private static int AuditRealStores()
    {
        IReadOnlyList<StoreTarget> targets = StoreCatalog.Discover();

        Console.WriteLine("Echte Anmeldedaten-Speicher (automatisch gefunden):");
        int ok = 0;
        foreach (StoreTarget target in targets)
        {
            if (ReadAuditManager.Enable(target.Path, target.Scope))
            {
                ok++;
                Console.WriteLine($"  ueberwacht  {target.Label,-26} {Shorten(target.Path)}");
            }
            else
            {
                Console.WriteLine($"  FEHLER      {target.Label,-26} {Shorten(target.Path)}");
            }
        }

        return ok;
    }

    private static int PlaceDecoys()
    {
        IReadOnlyList<DecoyPlacement> placements = DecoyInstaller.Install(DecoyPlan.Build(), Store());
        foreach (DecoyPlacement placement in placements)
        {
            string state = !placement.Managed ? "uebersprungen" : placement.Created ? "gelegt" : "verifiziert";
            Console.WriteLine($"  {state,-15} {Shorten(placement.Path)} {placement.Note}");
        }

        return placements.Count(placement => placement.Managed);
    }

    private static int Disarm()
    {
        IReadOnlyList<string> remaining = DecoyInstaller.Remove(DecoyPlan.Build(), Store());
        Console.WriteLine("Wache deaktiviert. Alte Dateien aus v0.1.0, Firewallregeln und separat "
            + "aktivierte Audits auf echten Speichern bleiben unveraendert.");
        foreach (string path in remaining)
        {
            Console.Error.WriteLine($"  Nicht entfernt (fehlend, gesperrt oder nicht verifiziert): {Shorten(path)}");
        }

        return remaining.Count == 0 ? 0 : 1;
    }

    private static async Task<int> WatchAsync(string[] args, CancellationToken cancellationToken)
    {
        bool observeOnly = args.Contains("--observe-only", StringComparer.OrdinalIgnoreCase);
        bool headless = args.Contains("--no-ui", StringComparer.OrdinalIgnoreCase);
        bool autoKill = args.Contains("--auto-kill", StringComparer.OrdinalIgnoreCase);
        bool logFanOut = args.Contains("--log-fanout", StringComparer.OrdinalIgnoreCase);

        IReadOnlyList<string> decoys = Store().Load();
        if (decoys.Count == 0)
        {
            Console.Error.WriteLine("Keine Koeder hinterlegt. Zuerst 'BmsWache arm' ausfuehren.");
            return 1;
        }

        var log = new FindingLog(StateDirectory());
        var options = ScoringOptions.Default;
        using var source = new SecurityLogAccessSource();
        var classifier = new PathVaultClassifier(decoys);
        var network = new FirewallNetworkGuard();

        IInterventionHandler intervention = headless
            ? new ConsoleInterventionHandler(log)
            : new DialogInterventionHandler();

        var service = new WatchService(
            source,
            classifier,
            new ThreatScorer(classifier, options),
            new ActivityTracker(options.ObservationWindow),
            new ProcessInspector(),
            new Win32ProcessController(),
            new MemoryInspector(),
            network,
            intervention,
            new WatchServiceOptions
            {
                ObserveOnly = observeOnly,
                AutoKill = autoKill,
                LogFanOut = logFanOut,
                AllowedProcesses = WatchConfiguration.DefaultAllowedProcesses,
                ProtectedProcesses = WatchConfiguration.DefaultProtectedProcesses,
            });

        service.ThreatDetected += (_, assessment) => log.Write(
            $"{assessment.Process.Name} (PID {assessment.Process.ProcessId}) - {assessment.Score} Punkte - "
            + string.Join(" | ", assessment.Reasons.Select(ReasonText.Describe)),
            assessment.Verdict == ThreatVerdict.Intervene ? "ALARM" : "WARN");

        service.InterventionStarted += (_, request) =>
        {
            log.Write($"Eingefroren: {request.Suspended}, Netzwerk gesperrt: "
                + $"{request.NetworkBlock?.Succeeded ?? false} - PID {request.Assessment.Process.ProcessId}",
                "ALARM");
            log.Record(request);
        };

        log.Write(new string('-', 60));
        log.Write($"Wache gestartet. {decoys.Count} Koeder (Reaktion nur auf Koeder-Treffer)"
            + (observeOnly ? ", NUR BEOBACHTEN" : string.Empty)
            + (autoKill ? ", AUTO-KILL" : string.Empty)
            + (logFanOut ? ", Faecher-Log an" : string.Empty)
            + (headless ? ", ohne Oberflaeche" : string.Empty));
        log.Write($"Protokoll: {log.TextPath}");

        using var heartbeat = new System.Threading.Timer(
            _ => log.Write($"Durchsatz: {service.ObservedEvents} gesehen, "
                + $"{service.ClassifiedEvents} zugeordnet, {source.DroppedEvents} verworfen"),
            null, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5));

        await service.RunAsync(cancellationToken).ConfigureAwait(false);

        log.Write($"Wache beendet. {service.ObservedEvents} gesehen, {service.ClassifiedEvents} zugeordnet.");
        return 0;
    }

    private static async Task<int> BenchmarkAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<string> decoys = Store().Load();
        if (decoys.Count == 0)
        {
            Console.Error.WriteLine("Keine Koeder hinterlegt. Zuerst 'BmsWache arm' ausfuehren.");
            return 1;
        }

        return await LatencyBenchmark.RunAsync(decoys, cancellationToken).ConfigureAwait(false);
    }

    private static int ListBlocks()
    {
        IReadOnlyList<string> blocks = new FirewallNetworkGuard().ListBlocks();
        if (blocks.Count == 0)
        {
            Console.WriteLine("Keine aktiven Netzwerksperren.");
            return 0;
        }

        foreach (string block in blocks)
        {
            Console.WriteLine($"  {block}");
        }

        Console.WriteLine();
        Console.WriteLine("Aufheben mit: BmsWache unblock \"<vollstaendiger Programmpfad>\"");
        return 0;
    }

    private static int Unblock(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("Aufruf: BmsWache unblock \"<vollstaendiger Programmpfad>\"");
            return 1;
        }

        bool removed = new FirewallNetworkGuard().RemoveBlock(args[1]);
        Console.WriteLine(removed ? "Sperre aufgehoben." : "Keine passende Sperre gefunden.");
        return removed ? 0 : 1;
    }

    private static int Inspect(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("Aufruf: BmsWache inspect <PID oder Prozessname>");
            return 1;
        }

        int[] processIds = int.TryParse(args[1], out int id)
            ? [id]
            : System.Diagnostics.Process.GetProcessesByName(args[1]).Select(process => process.Id).ToArray();

        if (processIds.Length == 0)
        {
            Console.Error.WriteLine($"Kein Prozess '{args[1]}' gefunden.");
            return 1;
        }

        var inspector = new MemoryInspector();
        var identities = new ProcessInspector();

        foreach (int processId in processIds)
        {
            ProcessIdentity identity = identities.Inspect(processId);
            MemoryReport report = inspector.Inspect(processId);

            Console.WriteLine();
            Console.WriteLine($"{identity.Name} (PID {processId})  Signatur: {identity.Signature}");
            Console.WriteLine($"  {identity.ImagePath ?? "Pfad unbekannt"}");

            if (!report.Accessible)
            {
                Console.WriteLine("  Speicherbild nicht lesbar.");
                continue;
            }

            foreach (AlteredExport export in report.AlteredExports)
            {
                Console.WriteLine($"  VERAENDERT: {export.Module}!{export.Function} - {export.Pattern}");
                Console.WriteLine($"              ist {export.ObservedBytes}, erwartet {export.ExpectedBytes}");
            }

            Console.WriteLine($"  {report.UnbackedRegions.Count} Bereiche ohne Datei, {report.UnbackedBytes / 1024} KB"
                + (report.HasHardEvidence ? "  <- enthaelt ein Programmabbild" : string.Empty));
        }

        return 0;
    }

    private static int Usage()
    {
        Console.WriteLine("BmsWache arm [--with-fanout]      Koeder legen (optional echte Speicher mitloggen)");
        Console.WriteLine("BmsWache watch                    stille Tray-Wache (Standard)");
        Console.WriteLine("BmsWache watch --console [--observe-only] [--auto-kill] [--log-fanout]");
        Console.WriteLine("BmsWache benchmark                Latenz messen");
        Console.WriteLine("BmsWache inspect <PID|Name>       Speicherbild pruefen");
        Console.WriteLine("BmsWache blocks                   Netzwerksperren anzeigen");
        Console.WriteLine("BmsWache unblock <Pfad>           Sperre aufheben");
        Console.WriteLine("BmsWache disarm                   Koeder entfernen");
        return 1;
    }

    private static DecoyStore Store() => new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BMSWache", "owned-v2.json"));

    public static string StateDirectory() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BMSWache");

    private static string Shorten(string path) =>
        path.Replace(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "~", StringComparison.OrdinalIgnoreCase);

    private static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
