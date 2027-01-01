# BMS Wache

> [!CAUTION]
> **Bitte v0.1.0 und insbesondere `disarm` nicht ausführen. Der Befehl kann echte Anwendungsdaten löschen.** Eine laufende Wache über das Symbol neben der Uhr beenden und die Dateien vorerst unverändert lassen. Eine Korrektur ist in Arbeit.

> 🇬🇧 [English version](README.md)

Ein Wächter gegen Infostealer. Er angelt mit Ködern nach Programmen, die es auf deine
Passwörter, Cookies und Wallets abgesehen haben — und beendet sie, bevor sie was
mitnehmen.

## Warum ich das gebaut hab

Man lädt sich dauernd Freeware oder kostenlose Tools aus dem Internet — und das wird
nicht weniger. Wenn dein Antivirus die Datei nicht flaggt, denkst du: passt, ich bin
safe. Aber du weißt trotzdem nicht, ob im Hintergrund nicht doch was läuft.

Genau dafür ist die Wache da. Bei einem Open-Source-Projekt oder einem Download, bei dem
du dir nicht sicher bist und den der Defender durchwinkt, sagt sie dir: *Hey, da greift
gerade jemand auf deine Passwortdaten zu, der das nicht dürfte* — und blockiert es
sofort.

Ich wollte ein zusätzliches Sicherheitsgefühl, auch wenn ein Antivirus läuft. Ehrlich
gesagt finde ich's traurig, dass die großen Antivirenprogramme genau sowas nicht einfach
eingebaut haben. Ich versteh nicht, warum das nicht längst Standard ist.

## Was es macht

Die Wache ist nichts anderes als ein Angler.

Dieser Angler angelt mit seinem Köder nach Infostealern — nach Programmen, die es auf
deine Zugangsdaten, Session-Cookies und Wallet-Daten abgesehen haben und vielleicht im
Hintergrund laufen, ohne dass du's überhaupt merkst.

Er wirft seinen Köder aus. Er weiß, dass der beißen muss. Er wartet, bis er beißt. Und
sobald er beißt, zieht er ihn aus dem Wasser und eliminiert ihn.

Der Köder ist eine Datei, die wie echte Zugangsdaten aussieht, aber an einem Ort liegt,
an dem ein normales Programm nie sucht. Fasst sie trotzdem jemand an, hält die Wache ihn
im selben Moment fest, schaut nach, welches Programm dahintersteckt, kappt sein Netzwerk
und beendet es — bevor ein einziges Byte rausgeht.

## Was es nicht kann (ehrlich)

Ich muss ehrlich sein: Gegen wirklich perfide, eigens entwickelte und spezialisierte
Infostealer wird das wahrscheinlich nicht reichen.

Gegen die normalen — die, die in Cheats, Cracks und dubiosen Downloads stecken — sollte
die Wache um die 80 % abfangen. Gegen hochspezialisierte oder ganz neue Varianten: weiß
ich nicht. Es gibt viele Wege, so ein System auszutricksen.

Ich sage nicht, dass das hier 100 % sicher ist. Ich hab's auch nie so gebaut, dass es
das sein könnte — das ist schlicht nicht möglich. Aber ich hab es so sicher gemacht, wie
ich konnte. Gegen die Standard-Sorte kommt es sauber an, gegen die wirklich intelligenten
Spezialfälle nicht.

Und: Die Wache ersetzt keinen Virenschutz. Sie ist die zusätzliche Linie, nicht die
einzige. Lass deinen Virenschutz an.

## Für wen das ist

Für Leute, die dieselben Sorgen haben wie ich. Die sensible Daten auf dem Rechner haben
oder einfach viel speichern, und die sich frei bewegen wollen, ohne ständig im Hinterkopf
*könnte da jetzt ein Infostealer meine Passwörter klauen*. Mit der Wache weißt du: Wenn's
einer versucht, wird er sofort geblockt.

## Loslegen

Du brauchst Windows, Administratorrechte und `BmsWache.exe` (oder du baust sie selbst,
siehe unten). In PowerShell **als Administrator**, im Ordner mit der EXE:

```powershell
.\BmsWache.exe arm      # Köder legen
.\BmsWache.exe watch    # Wache läuft im Hintergrund, Symbol unten rechts bei der Uhr
```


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
- **Der Build ist öffentlich**: der Lauf unter [Actions](../../actions) und der Workflow
  in [.github/workflows/release.yml](.github/workflows/release.yml).

## Technik, kurz

C# / .NET 8, reine Windows-Bordmittel, **kein Kernel-Treiber**. Der Trick: Ein
Dateisystem-Oplock hält den Zugriff auf einen Köder im selben Moment an, in dem er
passiert; ein Kernel-ETW-Kanal nennt das zugreifende Programm in Millisekunden — dann
einfrieren, Netz kappen, beenden. Weil das im Dateisystem-Kern sitzt und nicht in der
API, laufen die üblichen Umgehungstricks (AMSI-Patching, ETW-Blinding, Direct Syscalls)
ins Leere. Signierte, legitime Programme (Virenscanner, Anti-Cheat, Systemdienste) sind
immun und werden nie angefasst. 51 Tests, keine Compiler-Warnungen.

## Mitmachen

Wenn die Wache bei dir mal wirklich was aufgehalten hat — dann freu ich mich, wenn du
kurz an mich denkst. Dafür hab ich's gemacht.

Und wenn du Verbesserungsvorschläge hast: mach einen Issue oder Pull Request auf, und am
liebsten schreib mich direkt an. Dann arbeiten wir gemeinsam dran.

— Salih Batanović &middot; BMS Digital Solutions &middot; [MIT-Lizenz](LICENSE)
