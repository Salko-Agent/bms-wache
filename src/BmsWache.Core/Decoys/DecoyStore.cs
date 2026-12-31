using System.Text.Json;

namespace BmsWache.Core.Decoys;

/// <summary>
/// Persists which decoys were placed. The watcher needs the exact paths, because
/// decoys live inside real credential-store locations and cannot be told apart
/// from genuine files by their shape.
/// </summary>
public sealed class DecoyStore
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    private readonly string _path;

    public DecoyStore(string path) => _path = path;

    public void Save(IEnumerable<string> paths)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        File.WriteAllText(_path, JsonSerializer.Serialize(paths.ToArray(), Options));
    }

    public IReadOnlyList<string> Load()
    {
        if (!File.Exists(_path))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<string[]>(File.ReadAllText(_path)) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    public void Clear()
    {
        if (File.Exists(_path))
        {
            File.Delete(_path);
        }
    }
}
