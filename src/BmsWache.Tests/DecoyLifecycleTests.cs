using BmsWache.Core.Decoys;
using Xunit;

namespace BmsWache.Tests;

public sealed class DecoyLifecycleTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("BmsWacheTests-").FullName;

    private string Manifest => Path.Combine(_root, "owned-v2.json");
    private string Target => Path.Combine(_root, "example.txt");
    private string Marker => Path.Combine(_root, "installed");
    private DecoyStore Store => new(Manifest);
    private DecoyApp[] Plan => [new DecoyApp("Fixture", [Marker],
        [new DecoyFile(Target, DecoyKind.Text, Text: "fixture")])];

    [Fact]
    public void DisarmWithNoManifestLeavesExistingFileAlone()
    {
        File.WriteAllText(Target, "private");
        Assert.Empty(DecoyInstaller.Remove(Plan, Store));
        Assert.Equal("private", File.ReadAllText(Target));
        Assert.False(File.Exists(Manifest));
    }

    [Fact]
    public void InstalledAppSkippedByArmIsAlsoSkippedByDisarm()
    {
        Directory.CreateDirectory(Marker);
        File.WriteAllText(Target, "private");
        Assert.Empty(DecoyInstaller.Install(Plan, Store));
        Assert.Empty(DecoyInstaller.Remove(Plan, Store));
        Assert.Equal("private", File.ReadAllText(Target));
    }

    [Fact]
    public void ExistingFileIsNeverAdoptedEvenWhenContentsMatch()
    {
        byte[] bytes = DecoyInstaller.Generate(Plan[0].Files[0]);
        File.WriteAllBytes(Target, bytes);
        Assert.False(Assert.Single(DecoyInstaller.Install(Plan, Store)).Managed);
        Assert.Empty(Store.Load(Plan));
        Assert.Empty(DecoyInstaller.Remove(Plan, Store));
        Assert.Equal(bytes, File.ReadAllBytes(Target));
    }

    [Fact]
    public void NewUnchangedFileSurvivesRearmAndCanBeRemovedOnce()
    {
        Assert.True(Assert.Single(DecoyInstaller.Install(Plan, Store)).Created);
        DecoyPlacement second = Assert.Single(DecoyInstaller.Install(Plan, Store));
        Assert.True(second.Managed);
        Assert.False(second.Created);
        Assert.Equal(Target, Assert.Single(Store.Load(Plan)));
        Assert.Empty(DecoyInstaller.Remove(Plan, Store));
        Assert.False(File.Exists(Target));
        Assert.Empty(DecoyInstaller.Remove(Plan, Store));
    }

    [Fact]
    public void SameLengthEditIsPreservedAndNotWatched()
    {
        DecoyInstaller.Install(Plan, Store);
        byte[] bytes = File.ReadAllBytes(Target);
        bytes[^1] ^= 1;
        File.WriteAllBytes(Target, bytes);
        Assert.Empty(Store.Load(Plan));
        Assert.False(Assert.Single(DecoyInstaller.Install(Plan, Store)).Managed);
        Assert.Equal(Target, Assert.Single(DecoyInstaller.Remove(Plan, Store)));
        Assert.Equal(bytes, File.ReadAllBytes(Target));
    }

    [Fact]
    public void ReplacementWithIdenticalBytesIsPreserved()
    {
        DecoyInstaller.Install(Plan, Store);
        string previous = Path.Combine(_root, "previous");
        File.Move(Target, previous);
        File.Copy(previous, Target);
        Assert.Empty(Store.Load(Plan));
        Assert.Single(DecoyInstaller.Remove(Plan, Store));
        Assert.True(File.Exists(Target));
    }

    [Fact]
    public void LockedFileCanBeRetriedWithoutResumingTheWatcher()
    {
        DecoyInstaller.Install(Plan, Store);
        using (File.Open(Target, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.Single(DecoyInstaller.Remove(Plan, Store));
        }

        Assert.Empty(Store.Load(Plan));
        Assert.Empty(DecoyInstaller.Remove(Plan, Store));
        Assert.False(File.Exists(Target));
    }

    [Fact]
    public void OutOfPlanPathIsNeverDeleted()
    {
        DecoyInstaller.Install(Plan, Store);
        Assert.Single(DecoyInstaller.Remove([], Store));
        Assert.True(File.Exists(Target));
    }

    [Theory]
    [InlineData("[\"old-path\"]")]
    [InlineData("{")]
    [InlineData("null")]
    public void LegacyOrCorruptManifestFailsClosed(string json)
    {
        File.WriteAllText(Target, "private");
        File.WriteAllText(Manifest, json);
        Assert.Throws<InvalidDataException>(() => DecoyInstaller.Remove(Plan, Store));
        Assert.Throws<InvalidDataException>(() => DecoyInstaller.Install(Plan, Store));
        Assert.Equal("private", File.ReadAllText(Target));
        Assert.Equal(json, File.ReadAllText(Manifest));
    }

    public void Dispose()
    {
        Directory.Delete(_root, recursive: true);
        GC.SuppressFinalize(this);
    }
}
