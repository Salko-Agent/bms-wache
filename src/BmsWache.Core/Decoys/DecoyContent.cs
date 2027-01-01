using System.Buffers.Binary;

namespace BmsWache.Core.Decoys;

public static class DecoyContent
{
    private const string FakeDiscordToken =
        "mfa.VGhpc0lzTm90QVJlYWxUb2tlbkl0SXNPbmx5SGVyZVRvVHJpcFRoZVdhdGNoZXJQbGVhc2VJZ25vcmU";

    private const int PageSize = 65536;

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

    public static byte[] SqliteDatabase()
    {
        byte[] db = new byte[PageSize];
        WriteSqliteHeader(db, pages: 1);
        db[100] = 0x0D;                 // page 1: empty leaf table b-tree
        return db;
    }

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
        // SQLite stores header fields in big-endian order.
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
        byte[] buffer = FillerBlock(12 * 1024, seed: 0x6C);
        byte[] token = System.Text.Encoding.ASCII.GetBytes(FakeDiscordToken);
        token.CopyTo(buffer, 2048);
        return buffer;
    }

    public static byte[] Blob(int size, byte seed) => FillerBlock(size, seed);

    public static byte[] Text(string content, int minimumSize)
    {
        byte[] body = System.Text.Encoding.UTF8.GetBytes(content);
        if (body.Length >= minimumSize)
        {
            return body;
        }

        byte[] padded = new byte[minimumSize];
        body.CopyTo(padded, 0);
        for (int i = body.Length; i < padded.Length; i++)
        {
            padded[i] = (byte)' ';
        }

        return padded;
    }

    // Cleanup regenerates these bytes to check for changes.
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
