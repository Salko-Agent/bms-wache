using BmsWache.Core.Intervention;

namespace BmsWache.App.Intervention;

public sealed class SilentInterventionHandler : IInterventionHandler
{
    public Task<InterventionDecision> AskAsync(InterventionRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(InterventionDecision.LeaveFrozen);
}
