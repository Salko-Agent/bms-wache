using System.Text.Json;

namespace BmsWache.Core.Decoys;

// Version 1 was a list of paths, including files the watcher did not create.
// Keep it separate. Never import or clean up a legacy entry automatically.
internal sealed record DecoyManifest(int Version, bool Armed, OwnedFile[] Files);

public sealed class DecoyStore
{
    private readonly string _path;

    public DecoyStore(string path) => _path = path;

    internal DecoyManifest Read()
    {
        if (!FileOwnership.IsPlainPath(_path))
        {
            throw new IOException("Ungueltiger Manifestpfad.");
        }

        try
        {
            using var stream = File.OpenRead(_path);
            if (stream.Length > 1024 * 1024)
            {
                throw new InvalidDataException("Manifest zu gross.");
            }

            DecoyManifest? state = JsonSerializer.Deserialize<DecoyManifest>(stream);
            if (state is not { Version: 2, Files: not null } ||
                state.Files.Any(item => item is null || string.IsNullOrWhiteSpace(item.Path) ||
                    item.FileId == 0 || item.Created == 0) ||
                state.Files.Select(item => item.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count() != state.Files.Length)
            {
                throw new InvalidDataException("Ungueltiges Koedermanifest.");
            }

            return state;
        }
        catch (FileNotFoundException)
        {
            return new DecoyManifest(2, false, []);
        }
        catch (DirectoryNotFoundException)
        {
            return new DecoyManifest(2, false, []);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Kein gueltiges v2-Koedermanifest.", ex);
        }
    }

    internal void Save(DecoyManifest state)
    {
        if (!FileOwnership.IsPlainPath(_path))
        {
            throw new IOException("Ungueltiger Manifestpfad.");
        }

        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        string temporary = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(stream, state);
            stream.Flush(flushToDisk: true);
        }

        File.Move(temporary, _path, overwrite: true);
    }

    public IReadOnlyList<string> Load() => Load(DecoyPlan.Build());

    internal IReadOnlyList<string> Load(IReadOnlyList<DecoyApp> apps)
    {
        DecoyManifest state = Read();
        if (!state.Armed)
        {
            return [];
        }

        var verified = new List<string>();
        foreach (DecoyApp app in apps.Where(DecoyInstaller.IsEligible))
        {
            foreach (DecoyFile file in app.Files)
            {
                OwnedFile? owner = Array.Find(state.Files, item => item.Path == file.Path);
                if (owner is not null && DecoyInstaller.TryVerify(file, owner, remove: false))
                {
                    verified.Add(file.Path);
                }
            }
        }

        return verified;
    }
}
