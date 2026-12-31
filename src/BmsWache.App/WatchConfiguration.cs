namespace BmsWache.App;

public static class WatchConfiguration
{
    /// <summary>
    /// Processes that may read a foreign credential store without being logged as
    /// fan-out. Only relevant when fan-out logging is enabled; it never affects
    /// the decoy response.
    /// </summary>
    public static IReadOnlySet<string> DefaultAllowedProcesses { get; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "chrome", "msedge", "opera", "opera_crashreporter", "brave", "vivaldi", "firefox",
            "Discord", "Update", "Exodus", "electrum", "filezilla", "WinSCP",
            "ssh", "ssh-agent", "git", "System", "svchost", "SearchIndexer",
            "MsMpEng", "backgroundTaskHost", "OneDrive", "explorer", "claude",
        };

    /// <summary>
    /// Processes that must never be frozen, blocked or killed — not even on a
    /// decoy hit. Killing an anti-cheat mid-game can mean a ban; killing an
    /// anti-virus mid-scan opens the door it was guarding. These are matched only
    /// when validly signed, so the name alone grants no immunity.
    /// </summary>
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
            // Anti-virus / security
            "MsMpEng", "NisSrv", "MpDefenderCoreService", "SecurityHealthService",
            "avguard", "avgnt", "avshadow", "avscan", "sched",
            "Avira.Spotlight.Service.Worker", "Avira.Spotlight.Service",
            "Avira.Systray", "Avira.ServiceHost", "Avira.OptimizerHost",
            // Core system — killing these bluescreens or logs the user out
            "System", "Registry", "smss", "csrss", "wininit", "winlogon",
            "services", "lsass", "svchost", "fontdrvhost", "dwm",
            // Self
            "BmsWache",
        };
}
