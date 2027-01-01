using BmsWache.Core.Intervention;

namespace BmsWache.App.Intervention;

public sealed class ConsoleInterventionHandler : IInterventionHandler
{
    private readonly FindingLog _log;

    public ConsoleInterventionHandler(FindingLog log) => _log = log;

    public Task<InterventionDecision> AskAsync(InterventionRequest request, CancellationToken cancellationToken)
    {
        _log.Write(
            $"Prozess {request.Assessment.Process.Name} (PID {request.Assessment.Process.ProcessId}) "
            + "bleibt eingefroren - keine Oberflaeche zum Nachfragen vorhanden.",
            "ALARM");

        return Task.FromResult(InterventionDecision.LeaveFrozen);
    }
}
