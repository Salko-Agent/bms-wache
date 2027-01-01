namespace BmsWache.Core.Network;

public sealed record BlockResult(bool Succeeded, string RuleName, string? Error);

public interface INetworkGuard
{
    BlockResult BlockOutbound(string imagePath, string reason);

    bool RemoveBlock(string imagePath);

    IReadOnlyList<string> ListBlocks();
}
