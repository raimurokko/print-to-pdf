<img src="../packages/extension-chrome/static/icons/icon-128.png" alt="" width="64" align="right">

# Anleitung

**Deutsch** · [English](guide.md)

Mit print-to-pdf speichern Sie Webseiten als **Beleg-PDF**. Jedes PDF zeigt oben den Titel der Seite und die Abrufzeit, unten die vollständige Adresse und die Seitenzahl. Daneben liegt eine JSON-Datei mit denselben Angaben und einer Prüfsumme. So können Sie später nachweisen, was wann auf welcher Seite stand.

Es gibt zwei Wege:

| | **Chrome-Erweiterung** | **Kommandozeile** |
|---|---|---|
| Wofür | einzelne Seiten, die Sie gerade lesen | viele Adressen auf einmal (Linkliste) |
| Cookies und Anmeldung | ja – wie in Ihrem Chrome | nein |
| Cookie-Banner, Bezahlschranke | bereits weggeklickt bzw. angemeldet | können im PDF erscheinen |
| Ablage | Download-Ordner von Chrome, wahlweise mit Unterordner | `~/Downloads` oder ein Ordner Ihrer Wahl |

**Faustregel:** Für Linklisten die Kommandozeile. Wenn im PDF nur ein Cookie-Banner oder eine Bezahlschranke steht, dieselbe Seite mit der Erweiterung speichern.

---

## Inhalt

1. [Vorbereitung (einmalig)](#1-vorbereitung-einmalig)
2. [Chrome-Erweiterung](#2-chrome-erweiterung)
3. [Kommandozeile](#3-kommandozeile)
4. [Was gespeichert wird](#4-was-gespeichert-wird)
5. [Hilfe bei Problemen](#5-hilfe-bei-problemen)

---

## 1. Vorbereitung (einmalig)

Sie brauchen:

- **Google Chrome** (aktuelle Version)
- **Node.js 24 oder neuer** – prüfen mit `node --version`, sonst von [nodejs.org](https://nodejs.org) installieren
- diesen Projektordner auf Ihrem Rechner (zum Beispiel per `git clone` oder als ZIP von GitHub)

Öffnen Sie ein Terminal im Projektordner (dort, wo die `README.md` liegt) und installieren Sie die Bausteine:

```bash
npm install
```

Das ist nur einmal nötig – und erneut, wenn Sie eine neue Version des Projekts holen.

---

## 2. Chrome-Erweiterung

### 2.1 Erweiterung bauen

Im Projektordner:

```bash
npm run build
```

Danach gibt es den Ordner `packages/extension-chrome/dist`. Diesen Ordner lädt Chrome im nächsten Schritt.

### 2.2 In Chrome laden

1. In Chrome die Adresse **`chrome://extensions`** öffnen.
2. Oben rechts den Schalter **Entwicklermodus** einschalten.
3. Oben links auf **Entpackte Erweiterung laden** klicken.
4. Den Ordner **`packages/extension-chrome/dist`** auswählen und bestätigen.
5. Die Erweiterung **Beleg-PDF** erscheint in der Liste.
6. Zum Anheften: in der Symbolleiste auf das **Puzzle-Symbol** klicken und bei „Beleg-PDF“ auf die **Stecknadel**. Jetzt ist das Symbol (Dokument mit grünem Haken) immer sichtbar.

> Chrome kann beim Start darauf hinweisen, dass Erweiterungen im Entwicklermodus aktiv sind. Das ist bei selbst geladenen Erweiterungen normal.

### 2.3 Seite speichern

1. Die gewünschte Seite öffnen. Cookie-Banner wegklicken, falls nötig anmelden, bis der Artikel lesbar ist.
2. Auf das Symbol **Beleg-PDF** klicken.
3. Oben erscheint kurz eine gelbe Leiste: *„Beleg-PDF“ hat mit dem Debuggen dieses Browsers begonnen*. Das ist **gewollt**: Über diesen Zugriff druckt die Erweiterung die Seite als PDF. Die Leiste verschwindet von selbst. Bitte nicht auf „Abbrechen“ klicken, solange gespeichert wird.
4. Das Symbol zeigt den Stand:
   - **…** – wird gespeichert
   - **OK** (grün) – fertig; wenn Sie mit der Maus auf das Symbol zeigen, sehen Sie den Dateinamen
   - **!** (rot) – Fehler; der Grund steht ebenfalls beim Zeigen auf das Symbol

PDF und JSON landen im **Download-Ordner von Chrome**.

### 2.4 Unterordner wählen (optional)

1. Mit der rechten Maustaste auf das Symbol **Beleg-PDF** klicken → **Optionen**.
2. Einen Unterordner eintragen, zum Beispiel `Belege/Cyber`, und **Speichern** klicken.

<img src="images/optionen.png" alt="Einstellungen der Erweiterung mit dem Feld „Unterordner im Download-Ordner“" width="520">

Chrome erlaubt nur Ordner **innerhalb** des Download-Ordners. Feld leer lassen = direkt im Download-Ordner.

### 2.5 Aktualisieren und entfernen

- **Neue Version:** im Projektordner `npm install` und `npm run build`, dann unter `chrome://extensions` bei „Beleg-PDF“ auf den **Kreispfeil** (Neu laden) klicken.
- **Entfernen:** unter `chrome://extensions` bei „Beleg-PDF“ auf **Entfernen** klicken.

---

## 3. Kommandozeile

### 3.1 Linkliste anlegen

Eine Textdatei, zum Beispiel `links.txt`, mit **einer Adresse pro Zeile**. Leere Zeilen und Zeilen, die mit `#` beginnen, werden übersprungen:

```text
# Cybervorfälle Dezember
https://www.heise.de/news/Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing-11558144.html
https://netzpolitik.org/2026/oeffentliche-verwaltung-bund-weicht-rechtliche-huerden-fuer-ki-einsatz-auf/
```

### 3.2 Starten

Im Projektordner:

```bash
node packages/cli/src/main.ts links.txt
```

Die Seiten werden nacheinander geladen und gespeichert. Sie sehen den Fortschritt, am Ende eine Zusammenfassung:

```text
Werbefilter: an (Listen vom 2026-12-12T00:46:44+01:00)
[1/2] https://www.heise.de/news/…
      gespeichert: Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf
      Werbung/Tracker blockiert: 3
[2/2] https://netzpolitik.org/2026/…
      gespeichert: oeffentliche-verwaltung-bund-weicht-rechtliche-huerden-fuer-ki-einsatz-auf.pdf

Fertig: 2 gespeichert, 0 fehlgeschlagen. Ordner: ~/Downloads
```

Ging etwas schief, steht unter **Fehlgeschlagen:** jede betroffene Adresse mit dem Grund. Diese Adressen können Sie in eine neue Liste kopieren und erneut versuchen – oder mit der Erweiterung speichern.

### 3.3 Optionen

| Option | Bedeutung | Beispiel |
|---|---|---|
| `--out <Ordner>` oder `-o` | Zielordner (wird angelegt, falls nötig) | `--out ~/Belege/Cyber` |
| `--timeout <Sekunden>` | Zeitlimit je Seite, 5–600 (Standard 60) | `--timeout 120` |
| `--lang de` / `--lang en` | Sprache der Ausgabe und im PDF | `--lang en` |
| `--no-adblock` | Werbung **nicht** herausfiltern – die Seite so speichern, wie sie geliefert wird | `--no-adblock` |
| `--chrome <Pfad>` | anderes Chrome verwenden | `--chrome "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta"` |
| `--help` | Hilfe anzeigen | |
| `--version` | Version anzeigen | |

**Zielordner dauerhaft festlegen:** Statt jedes Mal `--out` anzugeben, die Variable `PRINT_TO_PDF_OUT` setzen, zum Beispiel in `~/.zshrc`:

```bash
export PRINT_TO_PDF_OUT=~/Belege/Cyber
```

Reihenfolge: `--out` vor `PRINT_TO_PDF_OUT` vor `~/Downloads`.

**Liste aus einem anderen Programm:** Statt eines Dateinamens ein `-` angeben, dann wird die Liste von der Standardeingabe gelesen:

```bash
pbpaste | node packages/cli/src/main.ts -
```

### 3.4 Gut zu wissen

- Chrome läuft dabei **unsichtbar und ohne Ihre Anmeldungen und Cookies**. Jede Adresse wird in einer frischen, leeren Umgebung geöffnet.
- Deshalb kann bei manchen Seiten (zum Beispiel heise online) im PDF **nur das Cookie-Banner** stehen. Solche Seiten mit der Erweiterung speichern.
- **Werbefilter:** Standardmäßig blockiert die Kommandozeile Werbung und Tracker schon beim Laden und blendet übrig gebliebene Werbeflächen aus. Grundlage sind dieselben öffentlichen Listen, die auch Werbeblocker wie uBlock Origin nutzen (EasyList, EasyPrivacy und andere). Die Listen werden höchstens einmal pro Woche geladen und auf Ihrem Rechner zwischengespeichert (macOS: `~/Library/Caches/print-to-pdf`). Ohne Internet wird der letzte Stand genutzt; gibt es keinen, wird ohne Filter gespeichert. Der Filter lädt **keine Skripte** in die Seite, er blendet nur aus. Er stimmt **keinen Cookies zu**; viele Cookie-Fenster verschwinden trotzdem, weil sie von Werbe-Servern kommen. In der JSON-Datei steht unter `adBlocking`, ob und wie gefiltert wurde.
- Seiten, die Sie nur **mit Zustimmung oder Abo** lesen dürfen (zum Beispiel Spiegel, t-online), zeigen weiterhin diese Auswahl. Solche Seiten mit der Erweiterung speichern.
- Seiten, die einen Fehler melden (zum Beispiel „404 nicht gefunden“), werden **nicht** als PDF gespeichert, sondern in der Fehlerliste aufgeführt.
- Rückgabewert für Skripte: `0` = alles gespeichert, `1` = mindestens eine Seite fehlgeschlagen, `2` = falscher Aufruf.

---

## 4. Was gespeichert wird

Für jede Seite entstehen zwei Dateien mit gleichem Namen:

| Datei | Inhalt |
|---|---|
| `Titel-aus-der-Adresse.pdf` | Druckansicht der Seite, A4, ohne Hintergrundfarben und -bilder; Kopfzeile mit Titel und Abrufzeit, Fußzeile mit Adresse und „Seite x/y“ |
| `Titel-aus-der-Adresse.json` | Beleg-Daten für die maschinelle Auswertung |

**Dateiname:** stammt aus der Adresse, ohne Artikelnummer und Endung. Gibt es den Namen schon, wird „ (1)“, „ (2)“ … angehängt. **Es wird nie etwas überschrieben.**

**Beispiel für die JSON-Datei:**

```json
{
  "schema": "print-to-pdf/evidence",
  "schemaVersion": 1,
  "url": "https://www.heise.de/news/…-11558144.html",
  "finalUrl": "https://www.heise.de/news/…-11558144.html",
  "redirected": false,
  "title": "Jugendherbergen warnen nach Cyberangriff vor WhatsApp-Phishing | heise online",
  "retrievedAt": "2026-12-11T23:01:46+01:00",
  "pdf": {
    "fileName": "Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf",
    "sha256": "870f609d…",
    "sizeBytes": 1043552,
    "media": "print",
    "printBackground": false,
    "paper": "A4"
  },
  "tool": { "name": "print-to-pdf", "version": "0.1.0", "source": "cli" },
  "adBlocking": {
    "mode": "filter-lists",
    "lists": ["easylist/easylist.txt", "easylist/easyprivacy.txt", "…"],
    "listsFetchedAt": "2026-12-12T00:46:44+01:00",
    "blockedRequests": 3,
    "hiddenElements": true
  }
}
```

`adBlocking.mode` bedeutet: `filter-lists` = mit Werbefilter (Kommandozeile), `off` = ohne Filter (`--no-adblock`), `unavailable` = Filter gewünscht, aber Listen nicht ladbar, `browser` = so gedruckt, wie die Seite in Ihrem Chrome aussah – mit dem Werbeblocker, den Sie dort vielleicht installiert haben (Erweiterung).

- `url` – angefragte Adresse; `finalUrl` – Adresse nach Weiterleitungen
- `retrievedAt` – Abrufzeit mit Zeitzone
- `pdf.fileName` – der **tatsächliche** Dateiname des PDFs (auch mit „ (1)“)
- `pdf.sha256` – Prüfsumme des PDFs

**Prüfen, ob ein PDF unverändert ist** (macOS/Linux):

```bash
shasum -a 256 "Titel-aus-der-Adresse.pdf"
```

Stimmt der Wert mit `pdf.sha256` in der JSON-Datei überein, ist das PDF seit dem Speichern unverändert.

Titel, Adresse und Abrufzeit stehen außerdem in den **Dokumenteigenschaften** des PDFs (in Vorschau: *Werkzeuge → Informationen einblenden*).

---

## 5. Hilfe bei Problemen

| Problem | Lösung |
|---|---|
| Erweiterung: rotes **!** mit „Kein Zugriff auf diese Seite“ | Ein anderes Werkzeug greift gerade auf den Tab zu (Entwicklertools, eine andere Erweiterung). Schließen und erneut klicken; notfalls den Tab neu laden. |
| Erweiterung: „Diese Seite kann nicht gespeichert werden“ | Nur Seiten mit `http` oder `https` gehen – nicht `chrome://…`, neue Tabs oder lokale Dateien. |
| Erweiterung: Klick ohne Wirkung | Unter `chrome://extensions` prüfen, ob „Beleg-PDF“ eingeschaltet ist; ggf. Neu laden. |
| Kommandozeile: „Chrome konnte nicht gestartet werden“ | Ist Google Chrome installiert? Sonst den Pfad mit `--chrome` angeben. |
| Kommandozeile: „Zeitlimit … überschritten“ | Langsame Seite: `--timeout 120` versuchen. |
| Im PDF fehlt ein Bild, das zum Artikel gehört | Selten blockiert der Werbefilter zu viel. Dieselbe Seite mit `--no-adblock` speichern. |
| PDF zeigt nur Cookie-Banner oder Bezahlschranke | Seite im eigenen Chrome öffnen, Banner wegklicken bzw. anmelden, dann mit der Erweiterung speichern. |
| `node: command not found` oder Fehler bei `.ts`-Dateien | Node.js 24 oder neuer installieren (`node --version`). |
