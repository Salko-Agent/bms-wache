using System.Windows;
using BmsWache.Core.Intervention;
using BmsWache.Core.Memory;
using BmsWache.Core.Processes;
using BmsWache.Core.Scoring;

namespace BmsWache.App.Intervention;

public partial class InterventionWindow : Window
{
    private const int MaxListedPaths = 30;

    public InterventionWindow(InterventionRequest request)
    {
        InitializeComponent();

        ThreatAssessment assessment = request.Assessment;
        ProcessIdentity process = assessment.Process;

        SubtitleText.Text = request.Suspended
            ? "Der Prozess ist eingefroren und laeuft nicht weiter, bis du entscheidest."
            : "Der Prozess konnte NICHT eingefroren werden und laeuft weiter.";

        ProcessText.Text = string.Join(Environment.NewLine,
            $"Programm       {process.Name}",
            $"Pfad           {process.ImagePath ?? "unbekannt"}",
            $"Signatur       {process.Signature}{(process.Signer is null ? string.Empty : $"  ({process.Signer})")}",
            $"Gestartet von  {process.ParentDescription ?? "unbekannt"}",
            $"Bewertung      {assessment.Score} Punkte");

        ReasonList.ItemsSource = assessment.Reasons.Select(reason => $"•  {ReasonText.Describe(reason)}").ToList();
        MemoryText.Text = DescribeMemory(request.Memory);
        NetworkText.Text = DescribeNetwork(request);

        PathList.ItemsSource = assessment.Paths
            .Take(MaxListedPaths)
            .Concat(assessment.Paths.Count > MaxListedPaths
                ? [$"... und {assessment.Paths.Count - MaxListedPaths} weitere"]
                : Array.Empty<string>())
            .ToList();

        HintText.Text = "Im Zweifel beenden. Ein faelschlich beendetes Programm kannst du neu starten, "
            + "abgeflossene Zugangsdaten nicht zurueckholen.";
    }

    public InterventionDecision Decision { get; private set; } = InterventionDecision.LeaveFrozen;

    private static string DescribeNetwork(InterventionRequest request)
    {
        if (request.NetworkBlock is null)
        {
            return "Keine Sperre gesetzt - der Programmpfad war nicht zu ermitteln.";
        }

        if (!request.NetworkBlock.Succeeded)
        {
            return $"Sperre FEHLGESCHLAGEN: {request.NetworkBlock.Error}. "
                + "Daten koennten das Geraet weiterhin verlassen.";
        }

        return "Ausgehende Verbindungen dieses Programms sind gesperrt. "
            + "Beim Beenden bleibt die Sperre bestehen, damit ein Neustart nicht funkt. "
            + "Bei 'Fortsetzen' wird sie aufgehoben.";
    }

    private static string DescribeMemory(MemoryReport memory)
    {
        if (!memory.Accessible)
        {
            return "Speicherbild nicht lesbar - der Prozess ist geschuetzt oder bereits beendet.";
        }

        if (memory.AlteredExports.Count > 0)
        {
            IEnumerable<string> altered = memory.AlteredExports.Select(export =>
                $"{export.Module}!{export.Function} ({export.Purpose}): {export.Pattern}");

            return "Im Prozess wurden Schutzfunktionen stillgelegt: " + string.Join("; ", altered)
                + ". Das macht keine normale Software.";
        }

        if (memory.UnbackedRegions.Count == 0)
        {
            return "Unauffaellig - kein Hinweis auf eingeschleusten Code.";
        }

        string summary = $"{memory.UnbackedRegions.Count} ausfuehrbare Speicherbereiche ohne Datei dahinter "
            + $"({memory.UnbackedBytes / 1024} KB).";

        return memory.HasHardEvidence
            ? summary + " Darunter ein vollstaendiges Programmabbild - das Kennzeichen von Process Hollowing."
            : summary + " Das entsteht auch durch JIT-Uebersetzer und ist allein kein Beweis.";
    }

    private void OnRelease(object sender, RoutedEventArgs e)
    {
        Decision = InterventionDecision.Release;
        Close();
    }

    private void OnTerminate(object sender, RoutedEventArgs e)
    {
        Decision = InterventionDecision.Terminate;
        Close();
    }
}
