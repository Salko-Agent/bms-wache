using System.Collections.Frozen;

namespace BmsWache.Core.Classification;

public sealed class PathVaultClassifier : IVaultClassifier
{
    private static readonly (string Fragment, VaultKind Kind)[] PathRules =
    [
        (@"\Google\Chrome\", VaultKind.Chrome),
        (@"\Microsoft\Edge\", VaultKind.Edge),
        (@"\BraveSoftware\", VaultKind.Brave),
        (@"\Opera Software\", VaultKind.Opera),
        (@"\Vivaldi\", VaultKind.Vivaldi),
        (@"\Mozilla\Firefox\", VaultKind.Firefox),
        (@"\discord", VaultKind.Discord),
        (@"\Lightcord", VaultKind.Discord),
        (@"\.ssh", VaultKind.Ssh),
        (@"\.aws", VaultKind.CloudCredentials),
        (@"\.azure", VaultKind.CloudCredentials),
        (@"\gcloud", VaultKind.CloudCredentials),
        (@"\FileZilla", VaultKind.FileTransfer),
        (@"WinSCP", VaultKind.FileTransfer),
        (@"\Exodus", VaultKind.Wallet),
        (@"\Electrum", VaultKind.Wallet),
        (@"\Ethereum", VaultKind.Wallet),
        (@"\Solana", VaultKind.Wallet),
        (@"Local Extension Settings", VaultKind.WalletExtension),
        (@"\Telegram", VaultKind.Messenger),
        (@"\Signal", VaultKind.Messenger),
        (@"\KeePass", VaultKind.PasswordManager),
        (@"\Bitwarden", VaultKind.PasswordManager),
        (@"\1Password", VaultKind.PasswordManager),
    ];

    private static readonly FrozenDictionary<string, VaultKind> OwnerRules =
        new Dictionary<string, VaultKind>(StringComparer.OrdinalIgnoreCase)
        {
            ["chrome"] = VaultKind.Chrome,
            ["msedge"] = VaultKind.Edge,
            ["brave"] = VaultKind.Brave,
            ["opera"] = VaultKind.Opera,
            ["opera_crashreporter"] = VaultKind.Opera,
            ["vivaldi"] = VaultKind.Vivaldi,
            ["firefox"] = VaultKind.Firefox,
            ["discord"] = VaultKind.Discord,
            ["discordptb"] = VaultKind.Discord,
            ["discordcanary"] = VaultKind.Discord,
            ["ssh"] = VaultKind.Ssh,
            ["ssh-agent"] = VaultKind.Ssh,
            ["git"] = VaultKind.Ssh,
            ["filezilla"] = VaultKind.FileTransfer,
            ["winscp"] = VaultKind.FileTransfer,
            ["exodus"] = VaultKind.Wallet,
            ["electrum"] = VaultKind.Wallet,
            ["telegram"] = VaultKind.Messenger,
            ["signal"] = VaultKind.Messenger,
            ["keepassxc"] = VaultKind.PasswordManager,
            ["bitwarden"] = VaultKind.PasswordManager,
        }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    private readonly FrozenSet<string> _decoyPaths;
    private readonly string[] _decoySuffixes;

    /// <param name="decoyPaths">
    /// Absolute paths of the installed decoys. Decoys deliberately sit inside real
    /// credential-store locations — that is the only place a thief looks — so they
    /// cannot be told apart by path shape and must be matched by identity.
    /// </param>
    public PathVaultClassifier(IEnumerable<string>? decoyPaths = null)
    {
        string[] paths = decoyPaths?.ToArray() ?? [];
        _decoyPaths = paths.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

        // Windows redirects file access for packaged applications into
        // ...\Packages\<package>\LocalCache\Local\..., so the audit record can
        // report a different absolute path for the very same file. Matching the
        // application-specific tail keeps the decoy recognisable in that case.
        _decoySuffixes = paths
            .Select(ApplicationTail)
            .Where(tail => tail.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public VaultKind ClassifyPath(string objectPath)
    {
        ArgumentNullException.ThrowIfNull(objectPath);

        if (IsDecoy(objectPath))
        {
            return VaultKind.Decoy;
        }

        foreach ((string fragment, VaultKind kind) in PathRules)
        {
            if (objectPath.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return kind;
            }
        }

        return VaultKind.Unknown;
    }

    public VaultKind ClassifyOwner(string processName) =>
        OwnerRules.TryGetValue(processName, out VaultKind kind) ? kind : VaultKind.Unknown;

    private bool IsDecoy(string objectPath)
    {
        if (_decoyPaths.Contains(objectPath))
        {
            return true;
        }

        foreach (string suffix in _decoySuffixes)
        {
            if (objectPath.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// The portion of the path below the user's AppData root, e.g.
    /// "BraveSoftware\Brave-Browser\User Data\Default\Login Data". That part is
    /// identical whether the access was redirected or not.
    /// </summary>
    private static string ApplicationTail(string path)
    {
        foreach (string root in (string[])[@"\AppData\Local\", @"\AppData\Roaming\", @"\LocalCache\Local\", @"\LocalCache\Roaming\"])
        {
            int index = path.IndexOf(root, StringComparison.OrdinalIgnoreCase);
            if (index >= 0)
            {
                return path[(index + root.Length)..];
            }
        }

        return string.Empty;
    }
}
