using System.Drawing;
using System.Windows.Forms;
using BmsWache.Core.Audit;
using BmsWache.Core.Decoys;
using BmsWache.Core.Network;
using BmsWache.Core.Prevention;
using BmsWache.Core.Processes;

namespace BmsWache.App.Tray;

/// <summary>
/// Runs the watcher as a silent tray application: an icon in the notification
/// area, Windows balloon notifications on a block, and no window of its own.
/// Protection is synchronous — an oplock holds a thief inside its read of a decoy
/// until the process is suspended and cut off the network, so the data never
/// leaves. A legitimate, signed program that brushes a decoy is logged and left
/// alone.
/// </summary>
public sealed class TrayApplication : ApplicationContext
{
    private readonly NotifyIcon _icon;
    private readonly FindingLog _log;
    private readonly OplockPreventionService _prevention;
    private int _blockedCount;

    public TrayApplication(IReadOnlyList<string> decoys)
    {
        _log = new FindingLog(Program.StateDirectory());

        _prevention = new OplockPreventionService(
            new OplockGuard(decoys),
            new FileAccessEtwSource(),
            new ProcessInspector(),
            new Win32ProcessController(),
            new FirewallNetworkGuard(),
            new PreventionOptions
            {
                AutoKill = true,
                ProtectedProcesses = WatchConfiguration.DefaultProtectedProcesses,
                AllowedProcesses = WatchConfiguration.DefaultAllowedProcesses,
            });
        _prevention.Acted += OnActed;

        _icon = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Visible = true,
            Text = "BMS Wache - aktiv",
            ContextMenuStrip = BuildMenu(),
        };
        _icon.BalloonTipClicked += (_, _) => OpenLogFolder();

        Start(decoys.Count);
    }

    private void Start(int decoyCount)
    {
        _prevention.Start();

        _log.Write(new string('-', 60));
        _log.Write($"Tray-Wache gestartet. {_prevention.ArmedDecoys} von {decoyCount} Koeder scharf "
            + "(synchroner Oplock-Schutz).");

        if (!_prevention.ResolverActive)
        {
            _log.Write("ETW-Kernel-Session nicht aktiv - Oeffner koennen nicht identifiziert werden.", "ALARM");
            Notify("BMS Wache eingeschraenkt",
                "Der schnelle Erkennungskanal ist nicht verfuegbar. Bitte als Administrator neu starten.",
                ToolTipIcon.Warning);
        }
    }

    private ContextMenuStrip BuildMenu()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("BMS Wache", null, (_, _) => ShowStatus()).Enabled = false;
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Protokoll oeffnen", null, (_, _) => OpenLogFolder());
        menu.Items.Add("Status anzeigen", null, (_, _) => ShowStatus());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Beenden", null, (_, _) => ExitThread());
        return menu;
    }

    private void OnActed(object? sender, PreventionOutcome outcome)
    {
        _log.RecordJson(new
        {
            timestamp = DateTimeOffset.Now,
            note = outcome.Note,
            decoy = outcome.DecoyPath,
            immune = outcome.Immune,
            suspended = outcome.Suspended,
            killed = outcome.Killed,
            process = new
            {
                id = outcome.Process.ProcessId,
                name = outcome.Process.Name,
                path = outcome.Process.ImagePath,
                signature = outcome.Process.Signature,
                signer = outcome.Process.Signer,
            },
            network = outcome.Network is null ? null : new
            {
                blocked = outcome.Network.Succeeded,
                rule = outcome.Network.RuleName,
                error = outcome.Network.Error,
            },
        });

        if (outcome.Immune || !(outcome.Suspended || outcome.Killed || outcome.Network?.Succeeded == true))
        {
            _log.Write(
                $"{outcome.Process.Name} (PID {outcome.Process.ProcessId}) - {outcome.Note} "
                + $"[{Shorten(outcome.DecoyPath)}]");
            return;
        }

        _blockedCount++;
        _log.Write(
            $"BLOCKIERT: {outcome.Process.Name} (PID {outcome.Process.ProcessId}) - Koederzugriff, "
            + $"eingefroren: {outcome.Suspended}, beendet: {outcome.Killed}, "
            + $"Netzwerk gesperrt: {outcome.Network?.Succeeded ?? false}",
            "ALARM");

        string status = outcome.Killed ? "beendet" : outcome.Suspended ? "angehalten" : "nicht gestoppt";
        string network = outcome.Network?.Succeeded == true ? "gesetzt" : "nicht bestaetigt";
        string body = $"{outcome.Process.Name}: {status}. Ausgehende Firewallregel: {network}. "
            + "Vorherige Datenuebertragung unbekannt.";

        Notify("BMS Wache: Koederzugriff", body, ToolTipIcon.Warning);
        _icon.Text = $"BMS Wache - {_blockedCount} blockiert";
    }

    private void Notify(string title, string text, ToolTipIcon icon)
    {
        try
        {
            _icon.ShowBalloonTip(10_000, title, text, icon);
        }
        catch (Exception)
        {
            // A failed notification must never take the watcher down.
        }
    }

    private void ShowStatus() =>
        MessageBox.Show(
            $"BMS Wache ist aktiv.\n\n"
            + $"Scharfe Koeder: {_prevention.ArmedDecoys}\n"
            + $"Schneller Erkennungskanal: {(_prevention.ResolverActive ? "aktiv" : "inaktiv")}\n"
            + $"Blockiert in dieser Sitzung: {_blockedCount}\n\n"
            + $"Protokoll: {_log.TextPath}",
            "BMS Wache",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);

    private void OpenLogFolder()
    {
        try
        {
            System.Diagnostics.Process.Start("explorer.exe", $"/select,\"{_log.TextPath}\"");
        }
        catch (Exception)
        {
        }
    }

    private static string Shorten(string path) =>
        path.Replace(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "~",
            StringComparison.OrdinalIgnoreCase);

    protected override void ExitThreadCore()
    {
        _prevention.Dispose();
        _icon.Visible = false;
        _icon.Dispose();
        base.ExitThreadCore();
    }
}
