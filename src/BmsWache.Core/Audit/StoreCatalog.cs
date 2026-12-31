namespace BmsWache.Core.Audit;

public sealed record StoreTarget(string Path, AuditScope Scope, string Label);

/// <summary>
/// Finds the real credential stores present on this machine, so the audit
/// coverage is discovered rather than hand-maintained. Only existing paths are
/// returned; everything else is where decoys go instead.
/// </summary>
public static class StoreCatalog
{
    private static string Roaming => Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

    private static string Local => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    private static string Home => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

    public static IReadOnlyList<StoreTarget> Discover()
    {
        var targets = new List<StoreTarget>();

        foreach ((string root, string label) in ChromiumRoots())
        {
            AddChromium(targets, root, label);
        }

        AddFirefox(targets);
        AddDirectoryTree(targets, Path.Combine(Home, ".ssh"), "SSH-Schluessel");
        AddDirectoryTree(targets, Path.Combine(Home, ".aws"), "AWS-Zugaenge");
        AddDirectoryTree(targets, Path.Combine(Home, ".azure"), "Azure-Zugaenge");
        AddDirectoryTree(targets, Path.Combine(Home, ".config", "gcloud"), "gcloud");

        foreach (string variant in (string[])["discord", "discordptb", "discordcanary", "Lightcord"])
        {
            AddDirectoryTree(targets, Path.Combine(Roaming, variant, "Local Storage", "leveldb"), $"{variant}-Token");
        }

        AddDirectoryTree(targets, Path.Combine(Roaming, "Exodus", "exodus.wallet"), "Exodus-Wallet");
        AddDirectoryTree(targets, Path.Combine(Roaming, "Electrum", "wallets"), "Electrum-Wallet");
        AddDirectoryTree(targets, Path.Combine(Roaming, "Ethereum", "keystore"), "Ethereum-Keystore");
        AddDirectoryTree(targets, Path.Combine(Roaming, "Telegram Desktop", "tdata"), "Telegram-Sitzung");
        AddDirectoryTree(targets, Path.Combine(Roaming, "FileZilla"), "FileZilla");
        AddFile(targets, Path.Combine(Roaming, "WinSCP.ini"), "WinSCP");

        return targets;
    }

    private static IEnumerable<(string Root, string Label)> ChromiumRoots() =>
    [
        (Path.Combine(Local, "Google", "Chrome", "User Data"), "Chrome"),
        (Path.Combine(Local, "Microsoft", "Edge", "User Data"), "Edge"),
        (Path.Combine(Local, "BraveSoftware", "Brave-Browser", "User Data"), "Brave"),
        (Path.Combine(Local, "Vivaldi", "User Data"), "Vivaldi"),
        (Path.Combine(Roaming, "Opera Software", "Opera Stable"), "Opera"),
        (Path.Combine(Roaming, "Opera Software", "Opera GX Stable"), "Opera GX"),
    ];

    private static void AddChromium(List<StoreTarget> targets, string userData, string label)
    {
        if (!Directory.Exists(userData))
        {
            return;
        }

        AddFile(targets, Path.Combine(userData, "Local State"), $"{label} Schluessel");

        foreach (string profile in EnumerateProfiles(userData))
        {
            string profileDir = Path.Combine(userData, profile);
            AddFile(targets, Path.Combine(profileDir, "Login Data"), $"{label} {profile} Passwoerter");
            AddFile(targets, Path.Combine(profileDir, "Web Data"), $"{label} {profile} Formulardaten");

            // The Network folder holds Cookies; auditing the folder catches the
            // cookie file even when it is recreated.
            AddDirectoryTree(targets, Path.Combine(profileDir, "Network"), $"{label} {profile} Cookies");
        }
    }

    private static IEnumerable<string> EnumerateProfiles(string userData)
    {
        foreach (string dir in Directory.EnumerateDirectories(userData))
        {
            string name = Path.GetFileName(dir);
            if (name.Equals("Default", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))
            {
                yield return name;
            }
        }
    }

    private static void AddFirefox(List<StoreTarget> targets)
    {
        string profiles = Path.Combine(Roaming, "Mozilla", "Firefox", "Profiles");
        if (!Directory.Exists(profiles))
        {
            return;
        }

        foreach (string profile in Directory.EnumerateDirectories(profiles))
        {
            AddFile(targets, Path.Combine(profile, "logins.json"), "Firefox Passwoerter");
            AddFile(targets, Path.Combine(profile, "key4.db"), "Firefox Schluessel");
            AddFile(targets, Path.Combine(profile, "cookies.sqlite"), "Firefox Cookies");
        }
    }

    private static void AddFile(List<StoreTarget> targets, string path, string label)
    {
        if (File.Exists(path))
        {
            targets.Add(new StoreTarget(path, AuditScope.File, label));
        }
    }

    private static void AddDirectoryTree(List<StoreTarget> targets, string path, string label)
    {
        if (Directory.Exists(path))
        {
            targets.Add(new StoreTarget(path, AuditScope.DirectoryTree, label));
        }
    }
}
