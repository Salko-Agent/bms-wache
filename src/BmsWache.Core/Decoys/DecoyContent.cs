using System.Buffers.Binary;

namespace BmsWache.Core.Decoys;

/// <summary>
/// Generates decoy file contents that survive the two checks a careful stealer
/// makes before it commits: a size filter (skip tiny or empty files) and a header
/// or format check. The files therefore carry a valid magic/header and a
/// realistic size, and never contain a give-away word like "decoy". Full
/// parseability is not required — the audit event fires when the file is opened,
/// before any parsing.
/// </summary>
public static class DecoyContent
{
    // A fixed, non-functional token that matches the shape commodity stealers
    // grep for (mfa.<base64>), without being anyone's real token.
    private const string FakeDiscordToken =
        "mfa.VGhpc0lzTm90QVJlYWxUb2tlbkl0SXNPbmx5SGVyZVRvVHJpcFRoZVdhdGNoZXJQbGVhc2VJZ25vcmU";

    private const int PageSize = 65536;

    // Shape of a Chromium password_value: the "v10"/"v20" prefix that signals an
    // AES-GCM blob, followed by bytes that only look encrypted.
    private static readonly (string Origin, string Username)[] FakeLogins =
    [
        ("https://accounts.google.com/", "sync.master@gmail.com"),
        ("https://login.live.com/", "primary.account@outlook.com"),
        ("https://steamcommunity.com/login/", "steam_trader_88"),
        ("https://www.paypal.com/signin", "billing.contact@gmail.com"),
        ("https://www.amazon.de/ap/signin", "shopping.main@gmail.com"),
        ("https://web.telegram.org/", "+4367712345678"),
        ("https://github.com/login", "dev.primary@gmail.com"),
        ("https://www.binance.com/en/login", "trading.desk@gmail.com"),
    ];

    /// <summary>A valid, empty SQLite database of a realistic size (one 64 KiB page).</summary>
    public static byte[] SqliteDatabase()
    {
        byte[] db = new byte[PageSize];
        WriteSqliteHeader(db, pages: 1);
        db[100] = 0x0D;                 // page 1: empty leaf table b-tree
        return db;
    }

    /// <summary>
    /// A larger, convincing Chromium "Login Data" store (~512 KiB) — the fattest
    /// credential file on the system, so a stealer that ranks targets by size opens
    /// it first, while one that greps the raw bytes finds plausible origins,
    /// usernames and v10-prefixed password blobs. An SQLite reader sees an empty
    /// schema; either way the open has already raised the alarm. The blobs are
    /// deterministic filler, not a real secret.
    /// </summary>
    public static byte[] ChromiumLoginData()
    {
        const int Pages = 8;
        byte[] db = new byte[PageSize * Pages];
        WriteSqliteHeader(db, Pages);
        db[100] = 0x0D;

        Span<byte> body = db.AsSpan(PageSize);
        FillBytes(body, seed: 0x4C);

        int offset = 0;
        foreach ((string origin, string username) in FakeLogins)
        {
            string row = $"{origin}\n{username}\nv10";
            byte[] rowBytes = System.Text.Encoding.ASCII.GetBytes(row);
            if (offset + rowBytes.Length >= body.Length)
            {
                break;
            }

            rowBytes.CopyTo(body[offset..]);
            offset += 8192;
        }

        return db;
    }

    private static void WriteSqliteHeader(Span<byte> db, int pages)
    {
        // File header (first 100 bytes). Multi-byte integers are big-endian.
        "SQLite format 3\0"u8.CopyTo(db);
        db[16] = 0x00; db[17] = 0x01;   // page size 65536 (special-cased as 1)
        db[18] = 0x01;                  // write version (legacy)
        db[19] = 0x01;                  // read version (legacy)
        db[21] = 0x40;                  // max embedded payload fraction
        db[22] = 0x20;                  // min embedded payload fraction
        db[23] = 0x20;                  // leaf payload fraction
        BinaryPrimitives.WriteUInt32BigEndian(db[24..], 1);        // file change counter
        BinaryPrimitives.WriteUInt32BigEndian(db[28..], (uint)pages); // database size in pages
        BinaryPrimitives.WriteUInt32BigEndian(db[44..], 4);        // schema format number
        BinaryPrimitives.WriteUInt32BigEndian(db[56..], 1);        // text encoding = UTF-8
        BinaryPrimitives.WriteUInt32BigEndian(db[92..], 1);        // version-valid-for
        BinaryPrimitives.WriteUInt32BigEndian(db[96..], 3045001);  // SQLITE_VERSION_NUMBER
    }

    public static byte[] DiscordLevelDb()
    {
        // leveldb log files are binary with embedded strings; a stealer copies the
        // folder and greps for the token. Embed the fake token in plausible noise.
        byte[] buffer = FillerBlock(12 * 1024, seed: 0x6C);
        byte[] token = System.Text.Encoding.ASCII.GetBytes(FakeDiscordToken);
        token.CopyTo(buffer, 2048);
        return buffer;
    }

    /// <summary>Opaque binary blob of a plausible size, e.g. a wallet seed file.</summary>
    public static byte[] Blob(int size, byte seed) => FillerBlock(size, seed);

    public static byte[] Text(string content, int minimumSize)
    {
        byte[] body = System.Text.Encoding.UTF8.GetBytes(content);
        if (body.Length >= minimumSize)
        {
            return body;
        }

        // Pad with a trailing JSON/text-safe comment-like filler so the file
        // reaches a realistic size without changing its leading structure.
        byte[] padded = new byte[minimumSize];
        body.CopyTo(padded, 0);
        for (int i = body.Length; i < padded.Length; i++)
        {
            padded[i] = (byte)' ';
        }

        return padded;
    }

    /// <summary>
    /// Deterministic pseudo-random-looking bytes. Deterministic on purpose so the
    /// decoys are byte-stable across re-arming and contain no real secrets.
    /// </summary>
    private static byte[] FillerBlock(int size, byte seed)
    {
        byte[] buffer = new byte[size];
        FillBytes(buffer, seed);
        return buffer;
    }

    private static void FillBytes(Span<byte> buffer, byte seed)
    {
        uint state = 0x9E3779B9u ^ seed;
        for (int i = 0; i < buffer.Length; i++)
        {
            state = (state * 1664525u) + 1013904223u;
            buffer[i] = (byte)(state >> 24);
        }
    }
}
