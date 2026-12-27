# print-to-pdf

**Deutsch** · [English](#english)

Speichert Webseiten als Beleg-PDF: in der Druckansicht der Seite, ohne Hintergründe, auf A4, mit Kopfzeile (Titel, Abrufzeit nach ISO 8601 mit Zeitzone) und Fußzeile (vollständige Adresse, „Seite x/y“). Der Dateiname kommt aus der Adresse, zum Beispiel:

`https://www.heise.de/news/Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing-11558144.html`
→ `Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing_pdfa2u.pdf`

Jede Seite bekommt einen eigenen Ordner `Datum_Uhrzeit_Name__ptp` mit dem PDF als **PDF/A-2** (Archivformat), einer Textfassung des Artikels als Markdown, der Seite als MHTML, einem Bildschirmfoto, einem Web-Archiv (WACZ; in der Erweiterung MHTML, Bildschirmfoto und Web-Archiv nur nach ausdrücklicher Zustimmung, Web-Archiv per „neu laden und mitschneiden“ ohne Anmelde-Cookies), einer PDF/A-3-Kopie mit eingebetteter JSON-Datei und Textfassung, einer JSON-Datei (Adresse, Abrufzeit, Prüfsumme, TLP-Kennzeichen, Bewertung nach Admiralty Code, Hinweis „nicht vertrauenswürdiger Inhalt“, Seitendaten wie Veröffentlichungsdatum und gefundene Kennungen wie CVE-Nummern) und einer `manifest.json` mit den Prüfsummen aller Dateien. So lassen sich die Belege später maschinell auswerten; der Aufbau ist als JSON-Schema in [`schema/`](schema/) beschrieben. Für künftige Exporte liegen Rechtsrahmen-Profile in [`legal-frameworks/`](legal-frameworks/): wählbar, keines voreingestellt, keine Rechtsberatung (Anleitung 3.12).

**Stand:** Kernmodul, Kommandozeile und Chrome-Erweiterung funktionieren. Safari folgt später.

> 📖 **[Anleitung: Einrichtung, Chrome-Erweiterung laden, Kommandozeile nutzen](docs/anleitung.md)** – Schritt für Schritt, mit Beispielen und Hilfe bei Problemen.

### Aufbau

| Ordner | Inhalt |
|---|---|
| `packages/core` | Kernmodul, von allen Teilen genutzt |
| `packages/cli` | Kommandozeile für Linklisten |
| `packages/extension-chrome` | Chrome-Erweiterung |

### Kommandozeile

Ausführlich: [Anleitung, Abschnitt 3](docs/anleitung.md#3-kommandozeile)


Voraussetzung: Google Chrome und Node.js 24 oder neuer. Die Liste enthält eine Adresse pro Zeile; Zeilen mit `#` sind Kommentare.

```bash
npm install
node packages/cli/src/main.ts links.txt
```

Die Beleg-Ordner landen in `~/Downloads` oder im gewählten Ordner; dort führt das Werkzeug zusätzlich `index.jsonl` (eine Zeile je Beleg, neu aufbauen mit `print-to-pdf index <Ordner>`). Nachprüfen mit `print-to-pdf validate <Ordner>`. Suchen mit `print-to-pdf search "<Begriff>" [--case <Akte>]` (Index nur im Arbeitsspeicher, nichts wird geschrieben). Nichts wird überschrieben. Am Ende steht eine Liste der Fehler. Optionen: `--out <Ordner>` (oder Variable `PRINT_TO_PDF_OUT`; Standard `~/Downloads`), `--case <Akte>`, `case keygen|init|add|remove|note|check|prove|verify-proof|encrypt|open|reseal|rekey|sign|destroy|selectors|report` (mit `--case-fingerprint`, `--replace-pin`, `--add-signing-key`, `--force-unsigned`, `--despite-device-findings`, `--confirm`, `--recipient`, `--new-passphrase`, `--passphrase`, `--shares`, `--plain-shares`, `--shares-out`, `--holder`, `--variant`, `--key-file`, `--kind`), `--limit <n>`, `--profile <Stufe>`, `--allow-synced-folder`, `--timeout <Sekunden>`, `--lang de|en`, `--no-adblock`, `--tlp <Stufe>`, `--topic <Schema:Code>`, `--tag <Wort>`, `--collector <Pseudonym>`, `--persona <Text>`, `--private-record`, `--rating <Wert>`, `--pdfa-check <Weg>`, `--time-server <Wahl>`, `--no-time-sync`, `--no-timestamp`, `--tsa <Adresse>`, `--tsa-auth`/`--tsa-secret` (Anmeldung, Zugangsdaten aus Schlüsselbund oder Variable), `--no-trusted-list`, `--no-article`, `--no-mhtml`, `--no-screenshot`, `--no-wacz`, `--wacz-key <Verweis>`, `--timestamp-all`, `--no-network-evidence`, `--no-tdm-check`, `--proxy socks5://HOST:PORT` (alle Abrufe über Tor oder einen anderen SOCKS5-Proxy, Namen löst der Proxy auf; ohne erreichbaren Proxy keine Erfassung; oder Variable `PRINT_TO_PDF_PROXY`), `--direct-time-sync`, `--json`, `--bundle zip`, `--chrome <Pfad>`, `--help`.

**Werbefilter:** Standardmäßig werden Werbung und Tracker mit öffentlichen Filterlisten (EasyList, EasyPrivacy, uBlock-Origin-Listen) blockiert und Werbeflächen ausgeblendet. Die Listen werden höchstens einmal pro Woche geladen; der Filter fügt keine Skripte in die Seite ein und stimmt nichts zu. Die JSON-Datei vermerkt unter `adBlocking`, ob gefiltert wurde. `--no-adblock` speichert die Seite wie geliefert.

**PDF/A-Prüfung:** Ist das Prüfprogramm veraPDF vorhanden – am besten abgeschottet über Docker oder Podman, ohne Java auf dem Rechner –, prüft die Kommandozeile jedes PDF und trägt das Ergebnis in die JSON-Datei ein. Einrichtung: [Anleitung, Abschnitt 4](docs/anleitung.md#pdfa-archivformat-und-prüfung).

**Zeit und Zeitstempel:** Die Abrufzeit kommt geschützt per NTS von der PTB (andere Länder wählbar; Rückfall NTP, dann Rechneruhr). Über `manifest.json` holt die Kommandozeile einen Zeitstempel nach RFC 3161 (Standard DigiCert, Rückfall Sectigo; nur die Prüfsumme wird gesendet) und legt ihn als `manifest.tsr` ab. Abschaltbar mit `--no-time-sync` und `--no-timestamp`. Mit einer eigenen, qualifizierten Stelle (`--tsa`, auch mit Anmeldung) prüft die Kommandozeile gegen die signierten EU-Vertrauenslisten, ob der Dienst zum Zeitpunkt des Stempels qualifiziert war, und legt das Ergebnis in `manifest.tsr.json` ab. Mehr: [Anleitung, Abschnitt 4](docs/anleitung.md#abrufzeit-und-zeitstempel).

**Grenze:** Chrome läuft ohne Fenster, ohne Anmeldung und ohne Cookies. Zustimmungs- oder Abo-Auswahl und Bezahlschranken können deshalb im PDF stehen (zum Beispiel bei Spiegel oder heise online). Für solche Seiten die Erweiterung nutzen.

### Chrome-Erweiterung

Ausführlich: [Anleitung, Abschnitt 2](docs/anleitung.md#2-chrome-erweiterung)


```bash
npm install
npm run build
```

1. In Chrome `chrome://extensions` öffnen und oben rechts den **Entwicklermodus** einschalten.
2. **Entpackte Erweiterung laden** wählen und den Ordner `packages/extension-chrome/dist` auswählen.
3. Auf einer Seite das Symbol „Beleg-PDF“ in der Symbolleiste klicken (ggf. über das Puzzle-Symbol anheften).

Während des Speicherns zeigt Chrome kurz die gelbe Leiste „… hat begonnen, diesen Browser zu debuggen“. Das ist normal: Die Erweiterung braucht diesen Zugriff, um die Seite als PDF zu drucken. Der Beleg-Ordner landet im Download-Ordner von Chrome. In den Einstellungen der Erweiterung (Rechtsklick auf das Symbol → Optionen) lässt sich ein Unterordner wählen, zum Beispiel `Belege/Cyber`.

### Kernmodul

Das Modul in `packages/core/src/` hat keine Abhängigkeiten und greift weder auf einen Browser noch auf Dateien zu. PDF-Metadaten (Titel, Adresse, Zeit) werden als Anhang an das PDF geschrieben; die Bytes von Chrome bleiben dabei unverändert. Es liefert:

- `filenameFromUrl(url, title?)` – Dateiname aus der Adresse; Ersatz: Seitentitel ohne Seitennamen, dann Hostname
- `uniqueFilename(name, taken)` – hängt bei gleichen Namen „ (1)“, „ (2)“ … an
- `buildPrintSettings(…)` – Optionen für `Page.printToPDF` samt Kopf- und Fußzeile
- `buildEvidenceRecord(…)`, `buildPdfDocumentInfo(…)`, `sha256Hex(…)` – Beleg-Daten
- `capturePage(send, …)` – der ganze Ablauf über das DevTools-Protokoll, gemeinsam für Kommandozeile und Erweiterung

### Entwicklung

Voraussetzung: Node.js 24 oder neuer.

```bash
npm install
npm test
npm run typecheck
npm run check:repo -- --untracked
```

`npm run check:repo` prüft Dateien, Dateinamen und Workflows nach festen Regeln, in der ganzen Historie auch die Dateinamen und die Commit-Nachrichten; mit `--untracked` auch neue Dateien, die noch nicht zu git hinzugefügt sind, mit `--commit <Commit>` einen Commit, ohne ihn auszuchecken. `npm run check:lock -- --base origin/main` prüft das Lockfile: bei allen Paketen Quelle und Prüfsumme, bei neuen und geänderten auch Alter (mindestens 7 Tage) und Installationsskripte. Dafür fragt es die npm-Registry. Es meldet auch, wenn ein Paket oder ein Teil dieses Repos eine ältere Version einer Abhängigkeit bekommt als vorher oder ein unverändertes Paket andere Angaben hat. Pakete einzeln aktualisieren: `npm update <Name>`. In der CI prüfen außerdem actionlint und zizmor die Workflow-Dateien.

**Verfahren:** Wie ein Beleg entsteht, was er zeigt und was nicht, und wie Dritte ihn ohne dieses Werkzeug prüfen, beschreibt die [Verfahrensdokumentation](docs/verfahren.md) (Entwurf, anwaltliche Durchsicht ausstehend). Jedem Release liegt ein Testbericht bei (`npm run report`). Ab Version 0.13 werden Release-Dateien in GitHub Actions gebaut, mit signiertem Herkunftsnachweis (`gh attestation verify`); das Zip der Erweiterung ist reproduzierbar (`npm run pack`).

**Herkunft und Verwahrung:** Jeder Beleg hat eine feste Kennung (`captureId`), unterscheidet Original (Web-Archiv) und Abgeleitetes (PDF, Bildschirmfoto, Text), listet alle Veränderungen durch die Erfassung und enthält einen technischen Bericht (`capture-report.md`) im Aufbau des Berkeley Protocol. Neben dem Ordner beginnt eine **Verwahrkette** (`print-to-pdf custody` für spätere Ereignisse). Angaben zur erfassenden Person stehen nur als Pseudonym im Beleg; Klarname und IP auf Wunsch nur **versiegelt** daneben (`--private-record`).

**Erfassungsprotokoll:** Jeder Beleg enthält `capture-log.json` mit allen Schritten der Aufnahme (Zeiten, Ergebnis), Umgebung und Einstellungen – gelistet im Manifest und damit vom Zeitstempel erfasst. So lässt sich das Verfahren später nachvollziehen und wiederholen.

**Medienliste:** [`docs/media.md`](docs/media.md) zeigt rund 120 Quellen aus allen Kontinenten – Behörden, Fachmedien und Nachrichtenseiten – mit Prüfdatum und Ergebnis. Die Daten stehen in [`sites/media.json`](sites/media.json). Neu prüfen mit `npm run sites:check` (nur eine Quelle: `-- --only heise-security`, ein Land: `-- --country FR`). Es werden nur Messwerte gespeichert, keine Artikeltexte.

**Referenzdaten:** [`references.json`](references.json) nennt alle eingebauten Daten von außen (Schlüssel der EU-Vertrauensliste, veraPDF-Image, Zeitstempelstellen, Zeitserver, Filterlisten, Medienliste), jeweils mit Stand, letzter Änderung und letzter Prüfung. `npm run refs:check` prüft alles live und trägt das Prüfdatum ein; geänderte Werte werden nur gemeldet. Vor jedem Release ist der letzte Prüflauf höchstens 7 Tage alt.

**Bausteine von Dritten:** Alle mitgelieferten Bausteine mit Version und Lizenz stehen in [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md), maschinenlesbar als SBOM in [`sbom/`](sbom/) (CycloneDX 1.6 und SPDX 2.3). Neu erzeugen mit `npm run sbom`, prüfen mit `npm run sbom:check`. Die Erweiterung enthält Readability und turndown; ihre Lizenztexte liegen beim Bauen in `dist/THIRD-PARTY-NOTICES.txt`.

---

## English

Saves web pages as evidence PDFs: using the page's print layout, without backgrounds, on A4, with a header (title, retrieval time in ISO 8601 with time zone) and a footer (full address, "Page x of y"). The file name comes from the address, for example:

`https://www.heise.de/news/Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing-11558144.html`
→ `Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing_pdfa2u.pdf`

Each page gets its own folder `date_time_name__ptp` with the PDF as **PDF/A-2** (archive format), a text version of the article as Markdown, the page as MHTML, a screenshot, a web archive (WACZ; in the extension MHTML, screenshot and web archive only after explicit consent, the web archive via "reload and record" without sign-in cookies), a PDF/A-3 copy with the JSON file and the text version embedded, a JSON file (address, time of retrieval, checksum, TLP label, Admiralty Code rating, note "untrusted content", page facts such as the date published, and identifiers found such as CVE numbers) and a `manifest.json` with the checksums of all files. This makes the evidence easy to process by software later; the structure is described as JSON schema in [`schema/`](schema/). For future exports, legal framework profiles are in [`legal-frameworks/`](legal-frameworks/): you choose one or none, none is the default, and they are not legal advice (guide 3.12).

**Status:** Core module, command-line tool and Chrome extension work. Safari comes later.

> 📖 **[Guide: setup, loading the Chrome extension, using the command line](docs/guide.md)** – step by step, with examples and troubleshooting.

### Layout

| Folder | Content |
|---|---|
| `packages/core` | Core module, used by all parts |
| `packages/cli` | Command-line tool for link lists |
| `packages/extension-chrome` | Chrome extension |

### Command-line tool

In detail: [Guide, section 3](docs/guide.md#3-command-line)


Requires Google Chrome and Node.js 24 or newer. The list has one address per line; lines starting with `#` are comments.

```bash
npm install
node packages/cli/src/main.ts links.txt
```

The capture folders go to `~/Downloads` or the chosen folder; there the tool also keeps `index.jsonl` (one line per capture; rebuild with `print-to-pdf index <folder>`). Check again with `print-to-pdf validate <folder>`. Search with `print-to-pdf search "<term>" [--case <case>]` (index in memory only, nothing is written). Nothing is overwritten. At the end you get a list of errors. Options: `--out <folder>` (or the variable `PRINT_TO_PDF_OUT`; default `~/Downloads`), `--case <case>`, `case keygen|init|add|remove|note|check|prove|verify-proof|encrypt|open|reseal|rekey|sign|destroy|selectors|report` (with `--case-fingerprint`, `--replace-pin`, `--add-signing-key`, `--force-unsigned`, `--despite-device-findings`, `--confirm`, `--recipient`, `--new-passphrase`, `--passphrase`, `--shares`, `--plain-shares`, `--shares-out`, `--holder`, `--variant`, `--key-file`, `--kind`), `--limit <n>`, `--profile <level>`, `--allow-synced-folder`, `--timeout <seconds>`, `--lang de|en`, `--no-adblock`, `--tlp <level>`, `--topic <scheme:code>`, `--tag <word>`, `--collector <pseudonym>`, `--persona <text>`, `--private-record`, `--rating <value>`, `--pdfa-check <how>`, `--time-server <which>`, `--no-time-sync`, `--no-timestamp`, `--tsa <address>`, `--tsa-auth`/`--tsa-secret` (log-in, credentials from keychain or variable), `--no-trusted-list`, `--no-article`, `--no-mhtml`, `--no-screenshot`, `--no-wacz`, `--wacz-key <ref>`, `--timestamp-all`, `--no-network-evidence`, `--no-tdm-check`, `--proxy socks5://HOST:PORT` (every request through Tor or another SOCKS5 proxy, the proxy looks up names; no capture without a reachable proxy; or the variable `PRINT_TO_PDF_PROXY`), `--direct-time-sync`, `--json`, `--bundle zip`, `--chrome <path>`, `--help`.

**Ad filter:** By default, adverts and trackers are blocked with public filter lists (EasyList, EasyPrivacy, uBlock Origin lists) and ad boxes are hidden. The lists are downloaded at most once a week; the filter adds no scripts to the page and accepts nothing. The JSON file notes under `adBlocking` whether the page was filtered. `--no-adblock` saves the page as delivered.

**PDF/A check:** If the veraPDF checker is available – best sealed off through Docker or Podman, without Java on your computer – the command line checks every PDF and writes the result into the JSON file. Setup: [guide, section 4](docs/guide.md#pdfa-archive-format-and-check).

**Time and time-stamp:** The retrieval time comes from PTB, protected with NTS (other countries can be chosen; fallback NTP, then the computer clock). For `manifest.json` the command line gets an RFC 3161 time-stamp (default DigiCert, fallback Sectigo; only the checksum is sent) and saves it as `manifest.tsr`. Switch off with `--no-time-sync` and `--no-timestamp`. With your own qualified authority (`--tsa`, also with log-in), the command line checks against the signed EU trusted lists whether the service was qualified at the time of the stamp, and saves the result in `manifest.tsr.json`. More: [guide, section 4](docs/guide.md#time-of-retrieval-and-time-stamp).

**Limit:** Chrome runs without a window, without sign-in and without cookies. Consent or subscription choices and paywalls may therefore appear in the PDF (for example on Spiegel or heise online). Use the extension for those pages.

### Chrome extension

In detail: [Guide, section 2](docs/guide.md#2-chrome-extension)


```bash
npm install
npm run build
```

1. Open `chrome://extensions` in Chrome and turn on **Developer mode** (top right).
2. Choose **Load unpacked** and select the folder `packages/extension-chrome/dist`.
3. On a page, click the "Evidence PDF" icon in the toolbar (pin it via the puzzle icon if needed).

While saving, Chrome briefly shows the yellow bar "… started debugging this browser". This is expected: the extension needs this access to print the page as PDF. The capture folder goes to Chrome's download folder. In the extension's settings (right-click the icon → Options) you can choose a subfolder, for example `Evidence/Cyber`.

### Core module

The module in `packages/core/src/` has no dependencies and does not use a browser or files. PDF metadata (title, address, time) is appended to the PDF; the bytes from Chrome stay unchanged. It provides:

- `filenameFromUrl(url, title?)` – file name from the address; fallback: page title without the site name, then the host name
- `uniqueFilename(name, taken)` – adds " (1)", " (2)" … for duplicate names
- `buildPrintSettings(…)` – options for `Page.printToPDF`, including header and footer
- `buildEvidenceRecord(…)`, `buildPdfDocumentInfo(…)`, `sha256Hex(…)` – evidence data
- `capturePage(send, …)` – the whole flow over the DevTools protocol, shared by command-line tool and extension

### Development

Requires Node.js 24 or newer.

```bash
npm install
npm test
npm run typecheck
npm run check:repo -- --untracked
```

`npm run check:repo` checks files, file names and workflows against fixed rules, and the file names and commit messages of the whole history; with `--untracked` it also checks new files that are not added to git yet, with `--commit <commit>` it checks a commit without checking it out. `npm run check:lock -- --base origin/main` checks the lock file: source and checksum of all packages, and for new and changed ones also age (at least 7 days) and install scripts. It asks the npm registry for this. It also reports when a package or a part of this repo gets an older version of a dependency than before, or when an unchanged package has other details. Update packages one at a time: `npm update <name>`. In CI, actionlint and zizmor also check the workflow files.

**Method:** how a capture is made, what it shows and what it does not, and how third parties check it without this tool is described in the [method document](docs/method.md) (draft, legal review pending). Every release comes with a test report (`npm run report`). From version 0.13, release files are built in GitHub Actions with a signed provenance statement (`gh attestation verify`); the extension ZIP is reproducible (`npm run pack`).

**Origin and custody:** every capture has a fixed identifier (`captureId`), tells original (web archive) from derived (PDF, screenshot, text), lists every change capturing made, and contains a technical report (`capture-report.md`) in the Berkeley Protocol layout. Next to the folder, a **chain of custody** starts (`print-to-pdf custody` for later events). Details of the person capturing are in the capture only as a pseudonym; real name and IP, on request, only **sealed** next to it (`--private-record`).

**Capture log:** every capture contains `capture-log.json` with all steps of the capture (times, result), environment and settings – listed in the manifest and so covered by the time-stamp. The procedure can be followed and repeated later.

**Media list:** [`docs/media.md`](docs/media.md) shows about 120 sources from all continents – authorities, trade press and news sites – with check date and result. The data is in [`sites/media.json`](sites/media.json). Check again with `npm run sites:check` (one source: `-- --only heise-security`, one country: `-- --country FR`). Only measurements are kept, no article texts.

**Reference data:** [`references.json`](references.json) names all built-in outside data (EU trusted-list keys, veraPDF image, time-stamp authorities, time servers, filter lists, media list), each with the state of its content, last change and last check. `npm run refs:check` checks everything live and records the check date; changed values are only reported. Before every release, the last check is at most 7 days old.

**Third-party components:** All shipped components with version and licence are listed in [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md), machine-readable as SBOM in [`sbom/`](sbom/) (CycloneDX 1.6 and SPDX 2.3). Regenerate with `npm run sbom`, check with `npm run sbom:check`. The extension includes Readability and turndown; the build puts their licence texts into `dist/THIRD-PARTY-NOTICES.txt`.

---

MIT-Lizenz · MIT License – siehe · see [LICENSE](LICENSE)
