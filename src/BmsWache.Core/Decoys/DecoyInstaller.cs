using BmsWache.Core.Audit;

namespace BmsWache.Core.Decoys;

public sealed record DecoyPlacement(string Path, bool Created, bool Audited, string? Note);

public static class DecoyInstaller
{
    public static IReadOnlyList<DecoyPlacement> Install(IReadOnlyList<DecoyApp> apps)
    {
        var placements = new List<DecoyPlacement>();

        foreach (DecoyApp app in apps)
        {
            bool installed = IsInstalled(app);

            if (app.PlaceWhenInstalled && !installed)
            {
                placements.Add(new DecoyPlacement(app.Name, Created: false, Audited: false,
                    "App ist nicht installiert - kein Honeypot-Profil"));
                continue;
            }

            if (!app.PlaceWhenInstalled && installed)
            {
                placements.Add(new DecoyPlacement(app.Name, Created: false, Audited: false,
                    "App ist installiert - kein Koeder (kein Eingriff in echten Betrieb)"));
                continue;
            }

            foreach (DecoyFile file in app.Files)
            {
                placements.Add(Place(file));
            }
        }

        return placements;
    }

    public static void Remove(IReadOnlyList<DecoyApp> apps)
    {
        foreach (DecoyFile file in apps.SelectMany(app => app.Files))
        {
            try
            {
                if (File.Exists(file.Path))
                {
                    ReadAuditManager.Disable(file.Path, AuditScope.File);
                    File.Delete(file.Path);
                }
            }
            catch (Exception)
            {
                // Best effort; a locked or missing decoy must not abort disarm.
            }
        }
    }

    private static DecoyPlacement Place(DecoyFile file)
    {
        try
        {
            bool existed = File.Exists(file.Path);
            if (!existed)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(file.Path)!);
                File.WriteAllBytes(file.Path, Generate(file));
                File.SetAttributes(file.Path, FileAttributes.Normal);
            }

            // Re-enable the audit every time so re-arming repairs a decoy whose SACL
            // was dropped, and so an already-present decoy stays registered.
            bool audited = ReadAuditManager.Enable(file.Path, AuditScope.File);
            string? note = existed ? "existiert bereits" : null;
            if (!audited)
            {
                note = "Audit fehlgeschlagen";
            }

            return new DecoyPlacement(file.Path, Created: !existed, audited, note);
        }
        catch (Exception exception)
        {
            return new DecoyPlacement(file.Path, Created: false, Audited: false, exception.Message);
        }
    }

    private static byte[] Generate(DecoyFile file) => file.Kind switch
    {
        DecoyKind.Sqlite => DecoyContent.SqliteDatabase(),
        DecoyKind.ChromiumLoginData => DecoyContent.ChromiumLoginData(),
        DecoyKind.DiscordToken => DecoyContent.DiscordLevelDb(),
        DecoyKind.Blob => DecoyContent.Blob(file.BlobSize, file.BlobSeed),
        DecoyKind.Text => DecoyContent.Text(file.Text ?? string.Empty, minimumSize: 1024),
        _ => [],
    };

    private static bool IsInstalled(DecoyApp app) =>
        app.InstallMarkers.Any(marker => Directory.Exists(marker) || File.Exists(marker));
}
