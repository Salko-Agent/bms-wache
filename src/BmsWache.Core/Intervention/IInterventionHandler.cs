using BmsWache.Core.Memory;
using BmsWache.Core.Scoring;

namespace BmsWache.Core.Intervention;

public enum InterventionDecision
{
    Release,

    Terminate,

    LeaveFrozen,
}

public sealed record InterventionRequest(
    ThreatAssessment Assessment,
    MemoryReport Memory,
    bool Suspended,
    Network.BlockResult? NetworkBlock);

public interface IInterventionHandler
{
    // The process stays suspended while the user decides.
    Task<InterventionDecision> AskAsync(InterventionRequest request, CancellationToken cancellationToken);
}
