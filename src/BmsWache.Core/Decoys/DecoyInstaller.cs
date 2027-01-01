using BmsWache.Core.Audit;

namespace BmsWache.Core.Decoys;

public sealed record DecoyPlacement(string Path, bool Created, bool Audited, string? Note, bool Managed);

public static class DecoyInstaller
{
    internal static bool IsEligible(DecoyApp app) =>
        app.PlaceWhenInstalled == app.InstallMarkers.Any(marker => Directory.Exists(marker) || File.Exists(marker));

    public static IReadOnlyList<DecoyPlacement> Install(IReadOnlyList<DecoyApp> apps, DecoyStore store)
    {
        ArgumentNullException.ThrowIfNull(apps);
        ArgumentNullException.ThrowIfNull(store);
        DecoyManifest state = store.Read();
        var owned = state.Files.ToDictionary(entry => entry.Path, StringComparer.OrdinalIgnoreCase);
        var placements = new List<DecoyPlacement>();
        foreach (DecoyApp app in apps.Where(IsEligible))
        {
            foreach (DecoyFile file in app.Files)
            {
                bool created;
                try
                {
                    if (!FileOwnership.IsPlainPath(file.Path))
                    {
                        placements.Add(Skip(file, "Verknuepfung oder ungueltiger Pfad"));
                        continue;
                    }

                    created = !File.Exists(file.Path);
                    if (created)
                    {
                        byte[] payload = Generate(file);
                        if (payload.Length == 0)
                        {
                            placements.Add(Skip(file, "Leerer Koeder"));
                            continue;
                        }

                        Directory.CreateDirectory(Path.GetDirectoryName(file.Path)!);
                        using var stream = new FileStream(file.Path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                        stream.Write(payload);
                        stream.Flush(flushToDisk: true);
                        owned[file.Path] = FileOwnership.Identify(file.Path, stream.SafeFileHandle);
                    }
                    else if (!owned.TryGetValue(file.Path, out OwnedFile? owner) ||
                             !TryVerify(file, owner, remove: false))
                    {
                        placements.Add(Skip(file, "Fremde, geaenderte oder gesperrte Datei"));
                        continue;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    placements.Add(Skip(file, ex.Message));
                    continue;
                }

                // Persist ownership before touching audit settings. Never auto-adopt
                // a file left behind by a crash before this checkpoint.
                if (created)
                {
                    store.Save(new DecoyManifest(2, false, owned.Values.ToArray()));
                }

                bool audited = ReadAuditManager.Enable(file.Path, AuditScope.File);
                placements.Add(new DecoyPlacement(file.Path, created, audited,
                    audited ? null : "Audit fehlgeschlagen", Managed: true));
            }
        }

        store.Save(new DecoyManifest(2, placements.Any(p => p.Managed), owned.Values.ToArray()));
        return placements;
    }

    private static DecoyPlacement Skip(DecoyFile file, string note) =>
        new(file.Path, Created: false, Audited: false, note, Managed: false);

    public static IReadOnlyList<string> Remove(IReadOnlyList<DecoyApp> apps, DecoyStore store)
    {
        ArgumentNullException.ThrowIfNull(apps);
        ArgumentNullException.ThrowIfNull(store);
        DecoyManifest state = store.Read();
        if (state.Files.Length == 0)
        {
            return [];
        }

        // Disable watching before cleanup. Retain failed entries for a safe retry.
        store.Save(state with { Armed = false });
        var remaining = new List<OwnedFile>();
        foreach (OwnedFile owner in state.Files)
        {
            DecoyFile? file = apps.SelectMany(app => app.Files).FirstOrDefault(f => f.Path == owner.Path);
            if (file is null || !TryVerify(file, owner, remove: true))
            {
                remaining.Add(owner);
            }
        }

        store.Save(new DecoyManifest(2, false, remaining.ToArray()));
        return remaining.Select(owner => owner.Path).ToArray();
    }

    internal static bool TryVerify(DecoyFile file, OwnedFile owner, bool remove)
    {
        try
        {
            return FileOwnership.Verify(file, owner, remove);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static byte[] Generate(DecoyFile file) => file.Kind switch
    {
        DecoyKind.Sqlite => DecoyContent.SqliteDatabase(),
        DecoyKind.ChromiumLoginData => DecoyContent.ChromiumLoginData(),
        DecoyKind.DiscordToken => DecoyContent.DiscordLevelDb(),
        DecoyKind.Blob => DecoyContent.Blob(file.BlobSize, file.BlobSeed),
        DecoyKind.Text => DecoyContent.Text(file.Text ?? string.Empty, minimumSize: 1024),
        _ => [],
    };
}
