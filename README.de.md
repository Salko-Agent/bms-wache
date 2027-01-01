# BMS Wache

> [!CAUTION]
> **v0.1.0 wurde zurückgezogen. Niemals das alte `disarm` ausführen.** Es kann echte Anwendungsdaten löschen. Beende eine laufende alte Version über das Symbol neben der Uhr. Entferne die alte EXE, nachdem du sie beendet hast. Die alte Liste `koeder.json` belegt nicht, welche Dateien der Wache gehören. Bitte lösche die darin genannten Dateien nicht pauschal.

🇬🇧 [English version](README.md) · [Releases](https://github.com/Salko-Agent/bms-wache/releases)

BMS Wache ist ein zusätzlicher Schutz gegen Infostealer unter Windows. Sie legt Dateien mit erfundenen Anmeldedaten aus und überwacht, wer sie öffnet. Bei einem Treffer kann sie ein Programm automatisch anhalten, seinen Netzwerkzugriff sperren und es beenden.

## Warum ich das gebaut hab

Man lädt sich dauernd Freeware oder kostenlose Tools aus dem Internet — und das wird
nicht weniger. Wenn dein Antivirus die Datei nicht flaggt, denkst du: passt, ich bin
safe. Aber du weißt trotzdem nicht, ob im Hintergrund nicht doch was läuft.

Deshalb wollte ich sehen, wenn ein Programm nach meinen Anmeldedaten sucht. Die Wache legt dafür Köder aus.

## Was du vor dem Start wissen solltest

- Die Wache scannt keine Downloads. Ein Programm kann echte Daten lesen oder verschicken, bevor es auf einen Köder stößt. Ohne Köderkontakt greift der automatische Schutz nicht ein.
- Auch legitime Programme können einen Köder öffnen. Beim automatischen Beenden kann ungespeicherte Arbeit verloren gehen. Teste die Wache zuerst in einer virtuellen Maschine ohne persönliche Daten und lass deinen Virenschutz eingeschaltet.
- Ab v0.1.1 werden bestehende Dateien ohne eigenen Nachweis übersprungen. Alte Köder bleiben unverändert und werden nicht automatisch übernommen. Prüfe nach `arm` und `watch` im Menü **Status anzeigen**, wie viele Köder aktiv sind.

## Loslegen

Du brauchst Windows, Administratorrechte und `BmsWache.exe` (oder du baust sie selbst,
siehe unten). In PowerShell **als Administrator**, im Ordner mit der EXE:

```powershell
.\BmsWache.exe arm      # Köder legen
.\BmsWache.exe watch    # Wache läuft im Hintergrund, Symbol unten rechts bei der Uhr
```

**Beenden und aufräumen (ab v0.1.1)**

Beende die Wache zuerst über das Symbol neben der Uhr. Danach im selben Windows-Benutzerkonto als Administrator ausführen.

```powershell
.\BmsWache.exe disarm
```

Die Wache entfernt nur selbst erzeugte, unveränderte Köder aus ihrer neuen Liste. Unklare oder gesperrte Dateien bleiben liegen. Bei einer Warnung das Protokoll prüfen. Firewallregeln (`blocks`, `unblock <Pfad>`) und separat mit `--with-fanout` eingerichtete Audits auf echten Speichern bleiben bestehen.

**Selbst bauen** (empfohlen, dann weißt du, was läuft): das
[.NET 8 SDK](https://dotnet.microsoft.com/download), dann im Ordner `src`:

```bash
dotnet build -c Release
dotnet test -c Release
```

## Download prüfen

Die EXE unter **Releases** wird nicht auf meinem Rechner gebaut — GitHub Actions baut
sie direkt aus dem Quellcode dieses Repos. Du musst mir also nicht glauben, dass sie zum
Code passt, du kannst es selbst prüfen:

- **Provenance-Attestation** (am stärksten) — belegt, dass GitHub genau diese Datei aus
  diesem Repo im öffentlichen Workflow-Lauf gebaut hat:
  ```bash
  gh attestation verify BmsWache.exe --repo Salko-Agent/bms-wache
  ```
- **Prüfsumme**: die SHA-256 deines Downloads mit `SHA256SUMS.txt` im Release vergleichen.
- **Der Build ist öffentlich**: der Lauf unter [Actions](https://github.com/Salko-Agent/bms-wache/actions) und der Workflow
  in [.github/workflows/release.yml](.github/workflows/release.yml).

## Technik

C# und .NET 8. Die Wache verwendet Windows-Oplocks und ETW ohne eigenen Kernel-Treiber. Sie speichert die Dateikennung der eigenen Köder in `%LOCALAPPDATA%\BMSWache\owned-v2.json`. Vor dem Entfernen prüft sie Dateipfad, Identität und Inhalt über dasselbe exklusiv geöffnete Dateihandle. Ohne gültigen Nachweis wird nichts entfernt.

## Mitmachen

Wenn die Wache bei dir mal wirklich was aufgehalten hat — dann freu ich mich, wenn du
kurz an mich denkst. Dafür hab ich's gemacht.

Und wenn du Verbesserungsvorschläge hast: mach einen Issue oder Pull Request auf, und am
liebsten schreib mich direkt an. Dann arbeiten wir gemeinsam dran.

— Salih Batanović &middot; BMS Digital Solutions &middot; [MIT-Lizenz](LICENSE)
