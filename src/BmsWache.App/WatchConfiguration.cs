namespace BmsWache.App;

public static class WatchConfiguration
{
    // Tray mode skips intervention for these apps when the signature is valid.
    public static IReadOnlySet<string> DefaultAllowedProcesses { get; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "chrome", "msedge", "opera", "opera_crashreporter", "brave", "vivaldi", "firefox",
            "Discord", "Update", "Exodus", "electrum", "filezilla", "WinSCP",
            "ssh", "ssh-agent", "git", "System", "svchost", "SearchIndexer",
            "MsMpEng", "backgroundTaskHost", "OneDrive", "explorer", "claude",
        };

    // Keep critical Windows and security processes running.
    public static IReadOnlySet<string> DefaultProtectedProcesses { get; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            // Anti-cheat
            "EasyAntiCheat", "EasyAntiCheat_EOS", "EasyAntiCheat_Setup",
            "BEService", "BEDaisy", "BattlEye", "BEServer",
            "vgc", "vgtray", "vgk",                       // Riot Vanguard
            "anticheatexpert", "ACE-BASE", "ACE-Tray",    // ACE (Tencent)
            "GameGuard", "npggNT",                        // nProtect GameGuard
            "FACEIT", "faceitservice",
            // Antivirus
            "MsMpEng", "NisSrv", "MpDefenderCoreService", "SecurityHealthService",
            "avguard", "avgnt", "avshadow", "avscan", "sched",
            "Avira.Spotlight.Service.Worker", "Avira.Spotlight.Service",
            "Avira.Systray", "Avira.ServiceHost", "Avira.OptimizerHost",
            // Windows
            "System", "Registry", "smss", "csrss", "wininit", "winlogon",
            "services", "lsass", "svchost", "fontdrvhost", "dwm",
            // BMS Wache
            "BmsWache",
        };
}
