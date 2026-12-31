using BmsWache.Core.Memory;
using BmsWache.Core.Scoring;

namespace BmsWache.Core.Intervention;

public enum InterventionDecision
{
    /// <summary>Let the process continue; the access was legitimate.</summary>
    Release,

    Terminate,

    /// <summary>
    /// Keep the process suspended. The choice for unattended operation: releasing
    /// a suspected thief because nobody is around to answer defeats the purpose.
    /// </summary>
    LeaveFrozen,
}

public sealed record InterventionRequest(
    ThreatAssessment Assessment,
    MemoryReport Memory,
    bool Suspended,
    Network.BlockResult? NetworkBlock);

public interface IInterventionHandler
{
    /// <summary>
    /// Called once the process is already suspended. Implementations may block
    /// while asking the user; the process cannot make further progress.
    /// </summary>
    Task<InterventionDecision> AskAsync(InterventionRequest request, CancellationToken cancellationToken);
}
