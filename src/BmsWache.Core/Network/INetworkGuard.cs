namespace BmsWache.Core.Network;

public sealed record BlockResult(bool Succeeded, string RuleName, string? Error);

public interface INetworkGuard
{
    /// <summary>
    /// Blocks all outbound traffic for an executable. Survives process restarts,
    /// so a thief that relaunches still cannot reach its drop server.
    /// </summary>
    BlockResult BlockOutbound(string imagePath, string reason);

    bool RemoveBlock(string imagePath);

    IReadOnlyList<string> ListBlocks();
}
