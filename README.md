# print-to-pdf

**Deutsch** · [English](#english)

Speichert Webseiten als Beleg-PDF: in der Druckansicht der Seite, ohne Hintergründe, auf A4, mit Kopfzeile (Titel, Abrufzeit nach ISO 8601 mit Zeitzone) und Fußzeile (vollständige Adresse, „Seite x/y“). Der Dateiname kommt aus der Adresse, zum Beispiel:

`https://www.heise.de/news/Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing-11558144.html`
→ `Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf`

Neben jedem PDF liegt eine JSON-Datei mit Adresse, Adresse nach Weiterleitungen, Titel, Abrufzeit, SHA-256-Prüfsumme des PDFs und Programmversion. So lassen sich die Belege später maschinell auswerten.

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

PDF und JSON landen in `~/Downloads` oder im gewählten Ordner. Gibt es den Namen schon, wird „ (1)“, „ (2)“ … angehängt, wie bei Chrome; nichts wird überschrieben. Am Ende steht eine Liste der Fehler. Optionen: `--out <Ordner>` (oder Variable `PRINT_TO_PDF_OUT`; Standard `~/Downloads`), `--timeout <Sekunden>`, `--lang de|en`, `--no-adblock`, `--chrome <Pfad>`, `--help`.

**Werbefilter:** Standardmäßig werden Werbung und Tracker mit öffentlichen Filterlisten (EasyList, EasyPrivacy, uBlock-Origin-Listen) blockiert und Werbeflächen ausgeblendet. Die Listen werden höchstens einmal pro Woche geladen; der Filter fügt keine Skripte in die Seite ein und stimmt nichts zu. Die JSON-Datei vermerkt unter `adBlocking`, ob gefiltert wurde. `--no-adblock` speichert die Seite wie geliefert.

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

Während des Speicherns zeigt Chrome kurz die gelbe Leiste „… hat begonnen, diesen Browser zu debuggen“. Das ist normal: Die Erweiterung braucht diesen Zugriff, um die Seite als PDF zu drucken. PDF und JSON landen im Download-Ordner von Chrome. In den Einstellungen der Erweiterung (Rechtsklick auf das Symbol → Optionen) lässt sich ein Unterordner wählen, zum Beispiel `Belege/Cyber`. Gibt es den Namen schon, hängt Chrome „ (1)“ an.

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
```

---

## English

Saves web pages as evidence PDFs: using the page's print layout, without backgrounds, on A4, with a header (title, retrieval time in ISO 8601 with time zone) and a footer (full address, "Page x of y"). The file name comes from the address, for example:

`https://www.heise.de/news/Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing-11558144.html`
→ `Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf`

Next to each PDF there is a JSON file with the address, the address after redirects, the title, the retrieval time, the SHA-256 checksum of the PDF and the program version. This makes the evidence easy to process by software later.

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

PDF and JSON go to `~/Downloads` or the chosen folder. If a name exists, " (1)", " (2)" … is added, as Chrome does; nothing is overwritten. At the end you get a list of errors. Options: `--out <folder>` (or the variable `PRINT_TO_PDF_OUT`; default `~/Downloads`), `--timeout <seconds>`, `--lang de|en`, `--no-adblock`, `--chrome <path>`, `--help`.

**Ad filter:** By default, adverts and trackers are blocked with public filter lists (EasyList, EasyPrivacy, uBlock Origin lists) and ad boxes are hidden. The lists are downloaded at most once a week; the filter adds no scripts to the page and accepts nothing. The JSON file notes under `adBlocking` whether the page was filtered. `--no-adblock` saves the page as delivered.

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

While saving, Chrome briefly shows the yellow bar "… started debugging this browser". This is expected: the extension needs this access to print the page as PDF. PDF and JSON go to Chrome's download folder. In the extension's settings (right-click the icon → Options) you can choose a subfolder, for example `Evidence/Cyber`. If a name exists, Chrome adds " (1)".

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
```

---

MIT-Lizenz · MIT License – siehe · see [LICENSE](LICENSE)
