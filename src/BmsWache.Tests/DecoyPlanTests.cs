using System.Text;
using BmsWache.Core.Decoys;
using Xunit;

namespace BmsWache.Tests;

public sealed class DecoyPlanTests
{
    [Fact]
    public void ChromeAndEdgeDecoysOnlyLiveInTheUnregisteredHoneypotProfile()
    {
        // A decoy inside an installed browser is allowed only as the high-index
        // honeypot profile, which is never written to Local State and so can never
        // collide with a profile the browser itself creates.
        foreach (DecoyFile file in AllFiles())
        {
            bool inChromeOrEdge =
                file.Path.Contains(@"\Google\Chrome\", StringComparison.OrdinalIgnoreCase) ||
                file.Path.Contains(@"\Microsoft\Edge\", StringComparison.OrdinalIgnoreCase);

            if (inChromeOrEdge)
            {
                Assert.Contains(@"\Profile 88\", file.Path, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public void HoneypotProfilesArePlacedOnlyWhenTheBrowserIsInstalled() =>
        Assert.All(
            DecoyPlan.Build().Where(app => app.Files.Any(f =>
                f.Path.Contains(@"\Profile 88\", StringComparison.OrdinalIgnoreCase))),
            app => Assert.True(app.PlaceWhenInstalled));

    [Fact]
    public void ChromiumLoginDataIsValidSqliteAndTheLargestStore()
    {
        byte[] login = DecoyContent.ChromiumLoginData();

        Assert.Equal("SQLite format 3\0", Encoding.ASCII.GetString(login, 0, 16));
        Assert.True(login.Length > DecoyContent.SqliteDatabase().Length,
            "the honeypot store must out-size the plain decoys so a size-ranking stealer opens it first");
    }

    [Fact]
    public void EveryAppHasAnInstallMarkerSoInstalledAppsAreSkipped() =>
        Assert.All(DecoyPlan.Build(), app => Assert.NotEmpty(app.InstallMarkers));

    [Fact]
    public void SqliteDecoyHasValidHeaderAndRealisticSize()
    {
        byte[] db = DecoyContent.SqliteDatabase();

        Assert.True(db.Length >= 16 * 1024, "decoy must survive a size filter");
        Assert.Equal("SQLite format 3\0", Encoding.ASCII.GetString(db, 0, 16));
    }

    [Fact]
    public void NoGeneratedContentContainsAGiveawayWord()
    {
        // A stealer that inspects content must not be able to spot the bait by a
        // word like "decoy" or the tool's name.
        string[] forbidden = ["decoy", "koeder", "köder", "bms wache", "honeypot", "canary", "fake"];

        foreach (string text in TextContents())
        {
            foreach (string word in forbidden)
            {
                Assert.DoesNotContain(word, text, StringComparison.OrdinalIgnoreCase);
            }
        }

        string discord = Encoding.ASCII.GetString(DecoyContent.DiscordLevelDb());
        Assert.All(forbidden, word => Assert.DoesNotContain(word, discord, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void TextDecoysReachARealisticSize() =>
        Assert.All(TextContents(), text =>
            Assert.True(DecoyContent.Text(text, 1024).Length >= 1024));

    private static IEnumerable<DecoyFile> AllFiles() =>
        DecoyPlan.Build().SelectMany(app => app.Files);

    private static IEnumerable<string> TextContents() =>
        AllFiles().Where(f => f.Kind == DecoyKind.Text && f.Text is not null).Select(f => f.Text!);
}
