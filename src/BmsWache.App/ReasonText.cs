using BmsWache.Core.Classification;
using BmsWache.Core.Scoring;

namespace BmsWache.App;

/// <summary>
/// Turns scoring results into German prose. Kept out of the core so the scoring
/// logic stays language-neutral.
/// </summary>
public static class ReasonText
{
    public static string Describe(ThreatReason reason) => reason.Code switch
    {
        ThreatReasonCode.DecoyAccessed =>
            "Zugriff auf eine Koederdatei - diese Pfade kennt kein echtes Programm",

        ThreatReasonCode.ProcessNeverReadsCredentials =>
            $"Dieser Prozess hat im Normalbetrieb keinen Grund, Anmeldedaten zu lesen, "
            + $"greift aber auf {Join(reason.Vaults)} zu - das Bild eines uebernommenen Prozesses",

        ThreatReasonCode.ForeignVaultFanOut when reason.Vaults.Count == 1 =>
            $"Zugriff auf ein fremdes Anwendungsprofil: {Join(reason.Vaults)}",

        ThreatReasonCode.ForeignVaultFanOut =>
            $"{reason.Vaults.Count} fremde Anwendungsprofile in kurzer Folge: {Join(reason.Vaults)} "
            + "- dafuer gibt es im Normalbetrieb keinen Grund",

        ThreatReasonCode.EncryptionKeyWithPayload =>
            "Schluesseldatei UND Anmeldedaten zusammen gelesen - genau so wird ein Passwortarchiv gebaut",

        ThreatReasonCode.UnsignedBinary =>
            $"Programm ist nicht gueltig signiert (Status: {reason.Detail})",

        ThreatReasonCode.SuspiciousImageLocation =>
            $"Programm laeuft aus einem Ablageort, aus dem normalerweise nichts startet: {reason.Detail}",

        _ => reason.Code.ToString(),
    };

    public static string Describe(VaultKind vault) => vault switch
    {
        VaultKind.Decoy => "Koeder",
        VaultKind.Ssh => "SSH-Schluessel",
        VaultKind.CloudCredentials => "Cloud-Zugangsdaten",
        VaultKind.FileTransfer => "FTP-/SFTP-Zugaenge",
        VaultKind.Wallet => "Krypto-Wallet",
        VaultKind.WalletExtension => "Wallet-Erweiterung",
        VaultKind.PasswordManager => "Passwortspeicher",
        _ => vault.ToString(),
    };

    private static string Join(IReadOnlyList<VaultKind> vaults) =>
        string.Join(", ", vaults.Select(Describe));
}
