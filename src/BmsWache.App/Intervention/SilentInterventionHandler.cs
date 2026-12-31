using BmsWache.Core.Intervention;

namespace BmsWache.App.Intervention;

/// <summary>
/// For tray operation with auto-kill enabled: the kill happens before any
/// question is asked, so this is only reached if auto-kill is off. It then leaves
/// the process frozen rather than silently releasing a suspected thief.
/// </summary>
public sealed class SilentInterventionHandler : IInterventionHandler
{
    public Task<InterventionDecision> AskAsync(InterventionRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(InterventionDecision.LeaveFrozen);
}
