namespace BmsWache.Core.Decoys;

public enum DecoyKind
{
    Sqlite,
    ChromiumLoginData,
    DiscordToken,
    Blob,
    Text,
}

public sealed record DecoyFile(string Path, DecoyKind Kind, string? Text = null, int BlobSize = 0, byte BlobSeed = 0);

// PlaceWhenInstalled reverses the install check for browser profiles.
public sealed record DecoyApp(
    string Name,
    IReadOnlyList<string> InstallMarkers,
    IReadOnlyList<DecoyFile> Files,
    bool PlaceWhenInstalled = false);

public static class DecoyPlan
{
    private static string Roaming => Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

    private static string Local => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    private static string ProgramFiles => Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

    private static string ProgramFilesX86 => Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

    public static IReadOnlyList<DecoyApp> Build()
    {
        var apps = new List<DecoyApp>
        {
            DiscordVariant("Discord PTB", "discordptb", Path.Combine(Local, "DiscordPTB")),
            DiscordVariant("Discord Canary", "discordcanary", Path.Combine(Local, "DiscordCanary")),
            Chromium("Brave", Path.Combine(Local, @"BraveSoftware\Brave-Browser\User Data"),
                Path.Combine(Local, @"BraveSoftware\Brave-Browser\Application")),
            Chromium("Vivaldi", Path.Combine(Local, @"Vivaldi\User Data"),
                Path.Combine(Local, @"Vivaldi\Application")),
            Chromium("Opera", Path.Combine(Roaming, @"Opera Software\Opera Stable"),
                Path.Combine(Local, @"Programs\Opera")),
            Firefox(),
            Wallet("Exodus", Path.Combine(Roaming, @"Exodus\exodus.wallet"), Path.Combine(Local, "exodus"),
            [
                new DecoyFile(Path.Combine(Roaming, @"Exodus\exodus.wallet\seed.seco"), DecoyKind.Blob, BlobSize: 2048, BlobSeed: 0x5E),
                new DecoyFile(Path.Combine(Roaming, @"Exodus\exodus.wallet\passphrase.json"), DecoyKind.Text,
                    Text: """{"salt":"a1b2c3d4e5f6","n":16384,"r":8,"p":1}"""),
            ]),
            Wallet("Electrum", Path.Combine(Roaming, @"Electrum\wallets"), Path.Combine(ProgramFiles, "Electrum"),
            [
                new DecoyFile(Path.Combine(Roaming, @"Electrum\wallets\default_wallet"), DecoyKind.Text,
                    Text: """{"seed_version":18,"use_encryption":true,"wallet_type":"standard"}"""),
            ]),
            Wallet("Ethereum", Path.Combine(Roaming, @"Ethereum\keystore"), Path.Combine(ProgramFiles, "Geth"),
            [
                new DecoyFile(Path.Combine(Roaming, @"Ethereum\keystore\UTC--2024-02-01T09-00-00.000Z--a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"),
                    DecoyKind.Text, Text: """{"address":"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0","version":3}"""),
            ]),
            Telegram(),
            FileTransfer("FileZilla", Path.Combine(Roaming, "FileZilla"), Path.Combine(ProgramFiles, "FileZilla FTP Client"),
            [
                new DecoyFile(Path.Combine(Roaming, @"FileZilla\sitemanager.xml"), DecoyKind.Text,
                    Text: "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FileZilla3 version=\"3.66.5\">\n  <Servers />\n</FileZilla3>"),
                new DecoyFile(Path.Combine(Roaming, @"FileZilla\recentservers.xml"), DecoyKind.Text,
                    Text: "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FileZilla3 version=\"3.66.5\">\n  <RecentServers />\n</FileZilla3>"),
            ]),
            FileTransfer("WinSCP", Path.Combine(Roaming, "WinSCP-dummy"), Path.Combine(ProgramFilesX86, "WinSCP"),
            [
                new DecoyFile(Path.Combine(Roaming, "WinSCP.ini"), DecoyKind.Text, Text: WinScpIni),
                new DecoyFile(Path.Combine(Roaming, @"WinSCP\WinSCP.ini"), DecoyKind.Text, Text: WinScpIni),
            ]),
            BrowserHoneypot("Chrome", Path.Combine(Local, @"Google\Chrome\User Data")),
            BrowserHoneypot("Edge", Path.Combine(Local, @"Microsoft\Edge\User Data")),
        };

        return apps;
    }

    private const string WinScpIni =
        "[Configuration\\Security]\nUseMasterPassword=0\n\n[Configuration\\Interface]\n";

    // Leave the decoy profile out of the browser's Local State.
    private static DecoyApp BrowserHoneypot(string name, string userData)
    {
        string profile = Path.Combine(userData, "Profile 88");
        return new DecoyApp(name, [Path.Combine(userData, "Local State")],
        [
            new DecoyFile(Path.Combine(profile, "Login Data"), DecoyKind.ChromiumLoginData),
            new DecoyFile(Path.Combine(profile, @"Network\Cookies"), DecoyKind.Sqlite),
            new DecoyFile(Path.Combine(profile, "Web Data"), DecoyKind.Sqlite),
        ], PlaceWhenInstalled: true);
    }

    private static DecoyApp DiscordVariant(string name, string folder, string installMarker)
    {
        string leveldb = Path.Combine(Roaming, folder, @"Local Storage\leveldb");
        return new DecoyApp(name, [installMarker],
        [
            new DecoyFile(Path.Combine(leveldb, "000003.log"), DecoyKind.DiscordToken),
            new DecoyFile(Path.Combine(leveldb, "CURRENT"), DecoyKind.Text, Text: "MANIFEST-000002\n"),
            new DecoyFile(Path.Combine(leveldb, "LOG"), DecoyKind.Blob, BlobSize: 512, BlobSeed: 0x11),
        ]);
    }

    private static DecoyApp Chromium(string name, string userData, string installMarker)
    {
        string profile = Path.Combine(userData, "Default");
        return new DecoyApp(name, [installMarker],
        [
            new DecoyFile(Path.Combine(profile, "Login Data"), DecoyKind.Sqlite),
            new DecoyFile(Path.Combine(profile, @"Network\Cookies"), DecoyKind.Sqlite),
            new DecoyFile(Path.Combine(profile, "Web Data"), DecoyKind.Sqlite),
        ]);
    }

    private static DecoyApp Firefox()
    {
        string profile = Path.Combine(Roaming, @"Mozilla\Firefox\Profiles\x9k2m4p7.default-release");
        return new DecoyApp("Firefox",
            [Path.Combine(ProgramFiles, "Mozilla Firefox"), Path.Combine(ProgramFilesX86, "Mozilla Firefox")],
        [
            new DecoyFile(Path.Combine(profile, "logins.json"), DecoyKind.Text,
                Text: """{"nextId":2,"logins":[],"potentiallyVulnerablePasswords":[],"dismissedBreachAlertsByLoginGUID":{},"version":3}"""),
            new DecoyFile(Path.Combine(profile, "key4.db"), DecoyKind.Sqlite),
            new DecoyFile(Path.Combine(profile, "cookies.sqlite"), DecoyKind.Sqlite),
        ]);
    }

    private static DecoyApp Telegram()
    {
        string tdata = Path.Combine(Roaming, @"Telegram Desktop\tdata");
        return new DecoyApp("Telegram",
            [Path.Combine(Roaming, @"Telegram Desktop\Telegram.exe")],
        [
            new DecoyFile(Path.Combine(tdata, "key_datas"), DecoyKind.Blob, BlobSize: 1024, BlobSeed: 0x7E),
            new DecoyFile(Path.Combine(tdata, "D877F783D5D3EF8C"), DecoyKind.Blob, BlobSize: 4096, BlobSeed: 0x3A),
        ]);
    }

    private static DecoyApp Wallet(string name, string dataDir, string installMarker, IReadOnlyList<DecoyFile> files) =>
        new(name, [installMarker], files);

    private static DecoyApp FileTransfer(string name, string dataDir, string installMarker, IReadOnlyList<DecoyFile> files) =>
        new(name, [installMarker], files);
}
