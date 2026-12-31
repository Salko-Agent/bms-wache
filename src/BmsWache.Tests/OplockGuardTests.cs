using BmsWache.Core.Decoys;
using Xunit;

namespace BmsWache.Tests;

public sealed class OplockGuardTests
{
    [Fact]
    public void ArmsAnOplockOnAnExistingFile()
    {
        string path = Path.Combine(Path.GetTempPath(), $"bmswache_oplock_{Guid.NewGuid():N}.bin");
        File.WriteAllBytes(path, new byte[4096]);

        try
        {
            using var guard = new OplockGuard([path]);
            guard.Arm();

            Assert.Equal(1, guard.ArmedCount);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void SkipsAPathThatDoesNotExist()
    {
        string missing = Path.Combine(Path.GetTempPath(), $"bmswache_absent_{Guid.NewGuid():N}.bin");

        using var guard = new OplockGuard([missing]);
        guard.Arm();

        Assert.Equal(0, guard.ArmedCount);
    }

    [Fact]
    public void ReleaseReArmsTheDecoy()
    {
        string path = Path.Combine(Path.GetTempPath(), $"bmswache_oplock_{Guid.NewGuid():N}.bin");
        File.WriteAllBytes(path, new byte[4096]);

        try
        {
            using var guard = new OplockGuard([path]);
            guard.Arm();
            guard.Release(path);

            Assert.Equal(1, guard.ArmedCount);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
