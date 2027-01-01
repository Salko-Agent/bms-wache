# BMS Wache

> [!CAUTION]
> **Do not run v0.1.0 or its `disarm` command. It may delete existing application data.** If the watcher is running, exit via the tray icon. Leave files in place. A fix is in progress.

> *"Wache" is German for "guard".* &middot; 🇩🇪 [Deutsche Version](README.de.md)

A guard against infostealers for Windows. It fishes for them with bait — programs
that are after your passwords, cookies and wallets — and kills them before they can
take anything.

## Why I built this

You download free tools and freeware off the internet all the time, and that's not
going to stop. When your antivirus doesn't flag a file, you think: fine, I'm safe. But
you still don't really know whether something's running in the background.

That's exactly what BMS Wache is for. With an open-source project or a download you're
not sure about, one that Defender waves through, it tells you: *hey, something is
reading your password data that has no business doing that* — and blocks it on the spot.

I wanted an extra bit of peace of mind, even with an antivirus running. Honestly, I
find it sad that the big antivirus products don't just build something like this in. I
don't get why it isn't standard by now.

## What it does

BMS Wache is nothing more than an angler.

This angler fishes with bait for infostealers — programs after your credentials,
session cookies and wallet data, maybe running in the background without you even
noticing.

He casts his bait. He knows it has to bite. He waits until it bites. And the moment it
bites, he pulls it out of the water and finishes it.

The bait is a file that looks like real credentials but sits somewhere a normal program
never looks. If something touches it anyway, the Wache holds it in that very moment,
checks which program is behind it, cuts its network and shuts it down — before a single
byte goes out.

## What it can't do (honestly)

I'll be straight with you: against truly nasty, custom-built, specialised infostealers,
this probably won't be enough.

Against the normal ones — the kind that hide in cheats, cracks and sketchy downloads —
the Wache should catch around 80%. Against highly specialised or brand-new variants: I
don't know. There are plenty of ways to trick a system like this.

I'm not claiming this is 100% secure. I never built it to be — that's simply not
possible. But I made it as secure as I could. Against the standard kind it holds up
well; against the really clever, specialised ones it won't.

And: the Wache is not a replacement for your antivirus. It's the extra line, not the
only one. Keep your antivirus on.

## Who it's for

For people who have the same worries I do. Who keep sensitive data on their machine, or
just store a lot of it, and want to move around freely without that nagging thought in
the back of their head — *could there be an infostealer grabbing my passwords right
now?* With the Wache you know: if someone tries, they get blocked immediately.

## Getting started

You need Windows, administrator rights and `BmsWache.exe` (or build it yourself, see
below). In PowerShell **as administrator**, in the folder with the EXE:

```powershell
.\BmsWache.exe arm      # place the bait
.\BmsWache.exe watch    # the guard runs in the background, icon near the clock
```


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
- **The build is public**: see the run under [Actions](../../actions) and the workflow
  in [.github/workflows/release.yml](.github/workflows/release.yml).

## How it works, briefly

C# / .NET 8, plain Windows facilities, **no kernel driver**. The trick: a file-system
oplock stalls access to a bait file at the very moment it happens; a kernel ETW channel
names the accessing program within milliseconds — then freeze, cut the network,
terminate. Because this sits in the file-system kernel and not in the API, the usual
evasion tricks (AMSI patching, ETW blinding, direct syscalls) run into nothing. Signed,
legitimate programs (antivirus, anti-cheat, system services) are immune and never
touched. 51 tests, no compiler warnings.

## Contributing

If the Wache ever actually stops something for you — then I'd be glad if you spare me a
thought. That's what I made it for.

And if you've got ideas to make it better: open an issue or a pull request, and best of
all, reach out to me directly. Then we'll work on it together.

— Salih Batanović &middot; BMS Digital Solutions &middot; [MIT License](LICENSE)
