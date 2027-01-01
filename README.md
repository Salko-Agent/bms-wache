# BMS Wache

> [!CAUTION]
> **v0.1.0 was withdrawn. Never run its `disarm` command.** It may delete real application data. Exit the old watcher from the tray and remove the old executable. The legacy `koeder.json` list does not prove ownership. Do not bulk-delete the files listed there.

🇩🇪 [Deutsche Version](README.de.md) · [Releases](https://github.com/Salko-Agent/bms-wache/releases)

BMS Wache is an additional layer of protection against infostealers on Windows. It monitors files containing fake credentials. When a program opens one of these decoys, the watcher can suspend it, request an outbound firewall block and terminate it automatically.

## Why I built this

You download free tools and freeware off the internet all the time, and that's not
going to stop. When your antivirus doesn't flag a file, you think: fine, I'm safe. But
you still don't really know whether something's running in the background.

I wanted a way to spot programs looking for my credentials. That’s why the watcher uses bait.

## Before you start

- The watcher does not scan downloads. A program may read or send real data before touching a decoy. If it never touches one, automatic protection will not intervene.
- Legitimate programs can also touch decoys. Automatic termination can cause loss of unsaved work. Start in a virtual machine without personal data and keep antivirus protection enabled.
- Starting with v0.1.1, existing files without an ownership record are skipped. Legacy decoys are left untouched and are not adopted. After `arm` and `watch`, check the active decoy count in the tray menu under **Status anzeigen**.

## Getting started

You need Windows, administrator rights and `BmsWache.exe` (or build it yourself, see
below). In PowerShell **as administrator**, in the folder with the EXE:

```powershell
.\BmsWache.exe arm      # place the bait
.\BmsWache.exe watch    # the guard runs in the background, icon near the clock
```

**Stopping and cleanup (v0.1.1 or later)**

Exit the watcher from the tray first. Then run this as administrator under the same Windows account.

```powershell
.\BmsWache.exe disarm
```

Only unchanged files created and recorded by this version are eligible for removal. Unverified or locked files stay in place. Check any warnings. Firewall rules (`blocks`, `unblock <path>`) and audits explicitly enabled on real stores with `--with-fanout` remain in place.

**Build it yourself** (recommended — then you know what's running): the
[.NET 8 SDK](https://dotnet.microsoft.com/download), then in the `src` folder:

```bash
dotnet build -c Release
dotnet test -c Release
```

## Verify the download

The EXE under **Releases** is not built on my machine — GitHub Actions builds it
straight from this repository's source, so you don't have to take my word that it
matches the code. Check it any of these ways:

- **Provenance attestation** (strongest), confirms GitHub built this exact file from
  this repo in the public workflow run:
  ```bash
  gh attestation verify BmsWache.exe --repo Salko-Agent/bms-wache
  ```
- **Checksum**: compare the SHA-256 of your download against `SHA256SUMS.txt` on the
  release.
- **The build is public**: see the run under [Actions](https://github.com/Salko-Agent/bms-wache/actions) and the workflow
  in [.github/workflows/release.yml](.github/workflows/release.yml).

## Technical overview

C# and .NET 8, using Windows oplocks and ETW without a custom kernel driver. The watcher records file identities in `%LOCALAPPDATA%\BMSWache\owned-v2.json`. Cleanup checks the path against the plan, then verifies identity and content on the same exclusive file handle used for removal. No valid ownership record means no removal.

## Contributing

If the Wache ever actually stops something for you — then I'd be glad if you spare me a
thought. That's what I made it for.

And if you've got ideas to make it better: open an issue or a pull request, and best of
all, reach out to me directly. Then we'll work on it together.

— Salih Batanović &middot; BMS Digital Solutions &middot; [MIT License](LICENSE)
