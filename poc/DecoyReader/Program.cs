using System.Diagnostics;

// Stand-in for a credential thief: open a decoy exactly as a file-copy stealer
// would (FileShare.Read), read it, and record how far it got. If the guard works,
// this process is suspended inside the open and never writes its success marker.

if (args.Length < 1)
{
    Console.Error.WriteLine("Aufruf: DecoyReader <pfad> [markerpfad]");
    return 2;
}

string path = args[0];
string marker = args.Length > 1 ? args[1] : Path.Combine(Path.GetTempPath(), "decoyreader_marker.txt");
if (File.Exists(marker))
{
    Console.Error.WriteLine("Marker existiert bereits. Bitte einen neuen Pfad verwenden.");
    return 2;
}

var clock = Stopwatch.StartNew();
try
{
    using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
    byte[] buffer = new byte[4096];
    int read = stream.Read(buffer, 0, buffer.Length);
    long openedMs = clock.ElapsedMilliseconds;

    using (var output = new StreamWriter(new FileStream(marker, FileMode.CreateNew, FileAccess.Write, FileShare.None)))
    {
        output.Write($"gelesen: {read} Byte, nach {openedMs} ms");
    }
    Console.WriteLine($"Koeder gelesen: {read} Byte nach {openedMs} ms - NICHT geblockt.");
    return 0;
}
catch (Exception exception)
{
    Console.WriteLine($"Lesen oder Anlegen des Markers fehlgeschlagen nach {clock.ElapsedMilliseconds} ms: {exception.Message}");
    return 1;
}
