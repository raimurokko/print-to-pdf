[English version](method.md)

# Verfahrensdokumentation: Webseiten als Beleg sichern

- **Gilt für:** print-to-pdf ab Version 0.24.0 (Kommandozeile und Chrome-Erweiterung)
- **Stand:** 2026-12-13
- **Status:** Entwurf. Eine anwaltliche Durchsicht steht noch aus. Dieses Dokument beschreibt das Verfahren und seine Grenzen. Es ist keine Rechtsberatung und keine Zusage, dass ein Beleg vor Gericht anerkannt wird.

Diese Dokumentation richtet sich an alle, die Belege von print-to-pdf **verstehen, bewerten oder selbst prüfen** wollen: Analystinnen, Gutachter, Anwältinnen, Gerichte. Wie man das Werkzeug bedient, steht in der [Anleitung](anleitung.md).

## Inhalt

1. [Zweck und Geltung](#1-zweck-und-geltung)
2. [Begriffe](#2-begriffe)
3. [Grundsätze](#3-grundsätze)
4. [Ablauf einer Erfassung](#4-ablauf-einer-erfassung)
5. [Was entsteht](#5-was-entsteht)
6. [Schutzmaßnahmen](#6-schutzmaßnahmen)
7. [Was ein Beleg zeigt – und was nicht](#7-was-ein-beleg-zeigt--und-was-nicht)
8. [Fehlerquellen und wie sie sichtbar werden](#8-fehlerquellen-und-wie-sie-sichtbar-werden)
9. [Prüfung durch Dritte, Schritt für Schritt](#9-prüfung-durch-dritte-schritt-für-schritt)
10. [Prüfung des Werkzeugs](#10-prüfung-des-werkzeugs)
11. [Bezug zu Normen und Regeln](#11-bezug-zu-normen-und-regeln)

---

## 1. Zweck und Geltung

print-to-pdf sichert eine Webseite so, dass später nachvollziehbar ist:
- **was** der Server zu einem bestimmten Zeitpunkt geliefert hat;
- **wann** das war;
- **von welchem Server** und über welche Verbindung;
- **wie** die Sicherung entstand;
- dass die Dateien **seither nicht verändert** wurden.

Das Verfahren gilt für öffentlich erreichbare Webseiten. Für Seiten hinter einer Anmeldung, einem Zustimmungsfenster oder einer Bot-Abwehr gibt es die Chrome-Erweiterung. Sie sichert die Ansicht der Person, die gerade vor dem Bildschirm sitzt (Abschnitt 4.2).

## 2. Begriffe

| Begriff | Bedeutung |
|---|---|
| **Beleg** | Ein Ordner (oder eine ZIP-Datei) mit allen Dateien einer Erfassung. Name: Datum, Uhrzeit, Seitenname, Endung `__ptp`. |
| **Erfassung** | Der einmalige Vorgang: Seite laden, drucken, Dateien schreiben, Prüfsummen bilden, stempeln. |
| **Manifest** | `manifest.json`: Liste aller Dateien des Belegs mit SHA-256-Prüfsumme. |
| **Zeitstempel** | `manifest.tsr`: Bestätigung einer unabhängigen Zeitstempelstelle nach RFC 3161, dass es das Manifest zu diesem Zeitpunkt gab. |
| **Qualifizierter Zeitstempel** | Zeitstempel eines qualifizierten Vertrauensdiensteanbieters nach eIDAS. Ob die Stelle qualifiziert war, prüft das Werkzeug in den EU-Vertrauenslisten (`manifest.tsr.json`). |
| **Erfassungsprotokoll** | `capture-log.json`: jeder Schritt der Erfassung mit Zeiten, dazu Umgebung und Einstellungen. |
| **Netzbelege** | Teil `network` im Beleg-JSON: Weiterleitungen, Server-IP, Antwort-Kopfzeilen, TLS-Zertifikatskette, DNS-Antwort. |
| **Referenzdaten** | Von außen übernommene Daten, auf die das Werkzeug baut (Schlüssel der EU-Vertrauensliste, Zeitserver, Filterlisten …), mit Stand und Prüfdatum in `references.json`. |

## 3. Grundsätze

Das Verfahren orientiert sich an der Norm **ISO/IEC 27037** (Leitlinien zum Identifizieren, Sammeln, Erfassen und Sichern digitaler Beweise). Diese Norm nennt Ziele; print-to-pdf setzt sie so um:

| Grundsatz | Umsetzung |
|---|---|
| **Relevanz:** nur, was zur Sache gehört | Es wird genau die angegebene Adresse gesichert, keine weiteren Seiten. |
| **Zuverlässigkeit:** das Ergebnis ist richtig und ungestört | Frische, leere Browser-Umgebung je Seite; keine Klicks, keine Zustimmung, kein Umgehen von Schranken; Zeit von einer amtlichen Quelle (PTB, geschützt mit NTS). |
| **Hinlänglichkeit:** genug, um die Sache zu belegen | Druckansicht als PDF/A, auf Wunsch Bildschirmansicht (MHTML, Bildschirmfoto), Web-Archiv (WACZ), Textfassung, Netzbelege. |
| **Nachvollziehbar** | Erfassungsprotokoll mit jedem Schritt; diese Verfahrensdokumentation; offener Quelltext. |
| **Wiederholbar** | Gleiche Einstellungen und gleiche Version ergeben das gleiche Verfahren. Die Seite selbst kann sich aber ändern (Abschnitt 7). |
| **Begründbar** | Jede Entscheidung des Verfahrens ist hier oder im Quelltext begründet. |
| **Unverändert** | Prüfsummen aller Dateien im Manifest, Zeitstempel über das Manifest. Die erfasste Datei wird nie nachträglich verändert. |

## 4. Ablauf einer Erfassung

### 4.1 Kommandozeile (Standardweg)

Vor der ersten Seite eines Laufs:
1. **Zeit:** Die Uhr des Rechners wird mit einem Zeitserver abgeglichen. Standard ist die Physikalisch-Technische Bundesanstalt (PTB), geschützt mit NTS (RFC 8915). Gemessene Abweichung und Verfahren stehen im Beleg (`retrieval.clock`). Alle Zeiten im Beleg sind um diese Abweichung berichtigt.
2. **Werbefilter:** Werbe- und Trackerlisten aus fester Quelle werden geladen (höchstens wöchentlich). Es werden nur Sperr- und Ausblenderegeln genutzt, nie Skripte.
3. **Prüfer:** Ist veraPDF verfügbar, wird es für die PDF/A-Prüfung vorbereitet.

Für jede Seite (die Namen entsprechen den Einträgen in `capture-log.json`):

| Schritt | Was geschieht |
|---|---|
| `open-browser-context` | Ein neuer, leerer Browser-Kontext ohne Cookies und ohne Verlauf (Chrome im Hintergrund, Sandbox an). |
| `ad-filter` | Netzanfragen zu Werbe- und Trackerdiensten werden gesperrt. Die Hauptseite wird nie gesperrt. |
| `load-page` | Die Adresse wird geladen. Antwortet der Server mit einem Fehler (4xx, 5xx), entsteht kein Beleg. |
| `wait-for-quiet-network` | Warten, bis keine Anfragen mehr laufen. |
| `scroll-for-lazy-content` | Langsames Scrollen bis zum Ende, damit nachgeladene Bilder erscheinen; danach wieder warten. |
| `hide-ad-boxes` | Verbliebene Werbeflächen werden per Stylesheet ausgeblendet. Der Seiteninhalt (DOM) wird nicht verändert. |
| `print-and-read-page` | Druck als PDF über Chromes eigene Druckfunktion: Druckansicht der Seite, ohne Hintergründe, A4, Kopf- und Fußzeile mit Titel, Adresse, Zeit und Seitenzahl. Dabei werden Text und Seitendaten aus einer Kopie der Seite gelesen; die Seite selbst sieht davon nichts. |
| `record-web-archive` | Alle Antworten des Ladens werden für das Web-Archiv übernommen. |
| `network-facts` | Weiterleitungen, Server-IP, Kopfzeilen, TLS-Kette und eine DNS-Abfrage werden zusammengestellt; persönliche Daten werden geschwärzt (Abschnitt 6). |
| `check-tdm` | Vorbehalt für Text und Data Mining: Kopfzeile und Meta-Tag der Seite, dazu einmal je Server `tdmrep.json` und `robots.txt` (abschaltbar, Abschnitt 5). |
| `check-pdfa` | Das PDF wird zu PDF/A-2 ergänzt und, falls verfügbar, mit veraPDF geprüft. |
| `build-web-archive` | Das Web-Archiv (WACZ) wird gebaut. |
| `write-record` | Das Beleg-JSON wird geschrieben (mit den Prüfsummen von PDF, Textfassung und Zusatzdateien). |
| `build-pdfa3-copy` | Eine PDF/A-3-Kopie, in die Beleg-JSON und Textfassung eingebettet sind. |

Danach, nicht mehr im Protokoll:
- Das **Manifest** listet alle Dateien mit Prüfsumme, auch das Erfassungsprotokoll.
- Ein **Zeitstempel** wird über das Manifest geholt. Gesendet wird nur dessen SHA-256-Prüfsumme, nie Inhalt. Jede Antwort wird sofort geprüft: Prüfsumme, Zufallswert (Nonce), Signatur, Zertifikat für Zeitstempel, Kette bis zu einer vertrauenswürdigen Wurzel.
- **Bei einer eigenen Zeitstempelstelle** wird geprüft, ob sie zum Zeitpunkt des Stempels in der EU-Vertrauensliste als qualifizierter Zeitstempeldienst „granted“ war (`manifest.tsr.json`).
- Der erste Eintrag der **Verwahrkette** (`<Beleg>_custody.jsonl` neben dem Ordner) hält die Erfassung fest, mit der Prüfsumme des Manifests und des Zeitstempels.
- Eine Zeile in `index.jsonl` macht den Beleg auffindbar.

Vor dem Manifest entstehen außerdem:
- **`capture-report.md`**: ein lesbarer technischer Bericht, aufgebaut wie das Erhebungsformular in Annex IV des Berkeley Protocol (Erfassung, Ziel, Paket, Dienste, Veränderungen, Schritte);
- auf Wunsch die **versiegelte interne Aufzeichnung** (Abschnitt 6).

### 4.2 Chrome-Erweiterung

Die Erweiterung sichert die Seite **so, wie sie im Browser der Person gerade geladen ist**. Damit sind auch Seiten nach Anmeldung oder Zustimmung möglich. Unterschiede zur Kommandozeile:
- Es gibt keinen frischen Browser-Kontext. Die Seite zeigt, was diese Person sieht. Werbung hängt von den Einstellungen des Browsers ab (`adBlocking.mode` = `browser`).
- Die Zeit kommt von der Uhr des Rechners (`clock.method` = `system`).
- Bildschirmansicht und Web-Archiv enthalten die eigene Ansicht. Sie sind deshalb nur nach doppelter Bestätigung möglich und im Beleg vermerkt (`privateViewCapture`). Für das Web-Archiv wird die Seite neu geladen (`reloadedForArchive`). Anmelde-Kopfzeilen und gesendete Formulardaten werden dabei nie gespeichert.
- Der Zeitstempel ist abschaltbar und standardmäßig aus. Die Zertifikatskette prüft erst `print-to-pdf validate`.
- Netzbelege gibt es dort noch nicht.

## 5. Was entsteht

| Datei | Rolle im Beleg |
|---|---|
| `…_pdfa2u.pdf` (bzw. `2a`/`2b`) | **Maßgebliche Sicherung**: Druckansicht als PDF/A-2 mit Kopf- und Fußzeile. |
| `….json` | **Beleg-Daten**: Adressen, Zeiten, Uhr, Dateien mit Prüfsummen, Kennzeichnung (TLP), Seitendaten, Netzbelege. |
| `….md` | Textfassung des Artikels; **abgeleitet**, eine Arbeitshilfe, keine Sicherung. |
| `….mhtml`, `….png`, `….wacz` | Bildschirmansicht, Bildschirmfoto und Web-Archiv; ergänzend. |
| `…_pdfa3u.pdf` | PDF/A-3-Kopie mit eingebettetem Beleg-JSON und Textfassung. |
| `capture-log.json` | Erfassungsprotokoll (Abschnitt 4). |
| `capture-report.md` | Technischer Bericht (Annex-IV-Aufbau). |
| *neben dem Ordner:* `…_custody.jsonl` | Verwahrkette: Erfassung und alle späteren Ereignisse. |
| *nur in einer Akte:* `case.json`, `AKTE.txt` (kurze Erklärung der Ablage) und `ocfl/` (OCFL-1.1-Ablage: ein Objekt für das Akten-Protokoll mit `log/<n>.jsonl`, `stamps/`, `device-signatures/`, `signatures/`; ein Objekt je Beleg) | Akte: Kennung, Protokoll aller Aufnahmen und Austragungen mit Merkle-Wurzel, Zeitstempel je Ereignis, Gerätesignaturen und Erklärungen (Anleitung 3.10). Ältere Akten (vor 0.25) haben `case-log.jsonl` und `case-log/<n>.tsr` neben den Beleg-Ordnern. |
| *nur in einer Akte, Arbeitsmittel:* `selectors.json`, `case-report_….pdf` | Selektoren (Begriffe und Kennungen, deren Treffer markiert werden) und Fallbericht (PDF/A: Deckblatt mit Prüfergebnis, Belegliste mit Prüfsumme, Zeitstempel und Qualifikation, Selektor-Treffer, Protokoll, Verfahrenshinweis). Beide sind **keine Belege**: Sie stehen in keinem Manifest und nicht im Protokoll; jede Angabe im Bericht lässt sich an den Belegen in der Ablage nachprüfen. Die Suche schreibt nichts: Ihr Index entsteht im Arbeitsspeicher aus den Belegen (Anleitung 3.10). |
| *neben dem Ordner, nur auf Wunsch:* `…_private.json` | Versiegelte interne Aufzeichnung (Abschnitt 6). Nicht zur Weitergabe. |
| `manifest.json` | Prüfsummen aller oben genannten Dateien. |
| `manifest.tsr` | Zeitstempel über `manifest.json`. |
| `manifest.tsr.json` | Nur bei eigener Zeitstempelstelle: Ergebnis der Qualifikationsprüfung. |
| `timestamp-report.md` | Lesbare Zusammenfassung der Zeitstempel: Hash der Hashliste (SHA-256 von `manifest.json`), je Zeitstempel Stelle, Zeit und Qualifikation, Prüfweg mit OpenSSL. Entsteht nach dem Stempel und ist deshalb nicht von ihm gedeckt; `validate` vergleicht aber Hash, Zeiten und Qualifikation mit den geprüften Zeitstempeln und meldet Abweichungen. Die Erweiterung schreibt die Datei nicht. |

Im Beleg-JSON hat jede Datei die Angabe **`origin`**: `original` für das Web-Archiv mit den Rohantworten des Servers, `derived` für alles, was daraus gemacht wurde (PDF, MHTML, Bildschirmfoto, Textfassung). Dazu kommt `method`, das Verfahren. **`captureEffects`** listet jede Veränderung, die die Erfassung bewirkt hat (Druckansicht, ohne Hintergründe, Kopf- und Fußzeile, PDF/A, gesperrte Werbung, Scrollen, Schwärzungen). **`captureId`** ist eine feste Kennung, die auch in Manifest, Protokoll, Index und Verwahrkette steht und gleich bleibt, wenn der Ordner umbenannt wird. Für das PDF steht im Beleg-JSON zusätzlich **`sha1`** (ab 0.23): Manche Archive und Ermittlungsplattformen suchen Dokumente über SHA-1. Der Wert ist nur ein Suchschlüssel; SHA-1 ist nicht mehr kollisionsfest, die Unversehrtheit beruht auf SHA-256 und dem Zeitstempel.

**Original oder nicht?** `original` sagt für den ganzen Beleg, ob die Rohantworten des Servers gesichert sind: `kept: true` mit `role: "wacz"`, und `sameLoad` gibt an, ob PDF, MHTML und Bildschirmfoto aus **derselben** Seitenladung stammen wie das Web-Archiv. Die Kommandozeile lädt die Seite einmal: `true`. Die Erweiterung lädt sie für das Archiv neu: `false`. Ohne Web-Archiv steht `kept: false`, und `captureEffects` nennt `no-original-kept`: Es gibt dann nur Darstellungen der Seite. Hat die Erweiterung Anmelde-Header und Formulardaten aus dem Archiv entfernt, steht dort `credentials-removed`; das Archiv ist dann kein vollständiges Rohoriginal.

**Was die Seite sagt, was andere sagen, was Sie sagen.** `page` enthält, was die Seite oder Plattform über sich selbst angibt (Autor, Datum, Sprache …) – „laut Plattform“, ungeprüft. `assessments` ist für Einschätzungen Dritter vorgesehen, etwa eine C2PA-Prüfung oder einen KI-Detektor, mit Werkzeug, Version, betroffener Datei (Rolle), Ergebnis und Zeit; das Werkzeug füllt das Feld noch nicht selbst. `marking` ist Ihre eigene Einstufung (TLP, Admiralty Code). Die drei werden nie vermischt.

**Abschnitts-Kennungen.** Jeder Block der Textfassung (Überschrift, Absatz, Liste, Zitat, Tabelle, Code) hat eine Kennung wie `s-1a2b3c4d`. Sie steht als HTML-Kommentar (`<!-- s-1a2b3c4d -->`) in der Zeile davor; in Markdown-Ansichten ist sie unsichtbar, Programme und Sprachmodelle lesen sie. Die Kennung ist der Anfang der SHA-256 über den Blocktext (Unicode NFC, Leerraum zusammengefasst). Solange ein Absatz gleich bleibt, behält er seine Kennung – auch in einer späteren Erfassung derselben Seite, wenn davor etwas eingefügt wurde. Gleicher Text ein zweites Mal bekommt `-2`. Im Beleg-JSON listet `article.sections` Kennung, Art, Ebene und SHA-256 jedes Blocks; gekennzeichnet werden die ersten 2000 Blöcke, der Rest folgt ohne Kennung. Zusammenfassungen sollen Stellen über diese Kennung zitieren. Maßgeblich ist die Liste in `article.sections`: Ein Kommentar, der nur so aussieht, kann auch zum Seiteninhalt gehören (etwa in einem Codeblock).

**Kennzeichnung für CTI-Systeme.** `marking.machineTags` enthält TLP und Admiralty Code zusätzlich als exakte MISP-Taxonomie-Tags (`tlp:amber`, `admiralty-scale:source-reliability="b"`, `admiralty-scale:information-credibility="2"`). MISP und OpenCTI können sie ohne Zuordnungstabelle übernehmen.

**Kennungen in Exporten.** Objekte, die Exporte für andere Formate erzeugen (STIX 2.1, FollowTheMoney, CASE/UCO, MISP), bekommen feste Kennungen: UUID Version 5 (RFC 9562) im eigenen Namensraum dieses Werkzeugs `6e4ede4f-b7ec-4bb6-8a4f-193fe70f159a`, über den Namen `<Format>/<Objekttyp>/<Schlüssel>`. Der Schlüssel besteht nur aus festen Kennungen (`captureId`, Akten-Kennung, SHA-256-Werte, laufende Nummern), nie aus Titeln oder Adressen. Dasselbe Objekt bekommt so auf jedem Rechner und in jeder Version dieselbe Kennung, und Plattformen legen beim zweiten Import keine Doppel an. STIX-Beobachtungsobjekte (url, file …) folgen den Regeln der STIX-Spezifikation. Die STIX-Erweiterungsdefinition dieses Werkzeugs hat die feste Kennung `extension-definition--20ccee7d-ba57-4615-a80c-d76ed1e825b0`.

**Für Anbindungen an andere Werkzeuge** (Import in Archiv-, Recherche- oder CTI-Systeme) gilt: Jede Datei steht mit ihrer **Rolle** (`role`) in `manifest.json`. Werkzeuge wählen Dateien über die Rolle, nie über den Dateinamen, denn der kommt aus der Adresse der Seite. Die Rollen sind für Version 1 des Manifests fest: Es können neue dazukommen, aber keine wird umbenannt oder bekommt eine andere Bedeutung. Die Liste steht im Schema [`manifest-v1`](../schema/manifest-v1.schema.json):

| Rolle | Datei |
|---|---|
| `evidence-pdf` | Druckansicht als PDF/A-2 (maßgebliche Sicherung) |
| `evidence-pdfa3` | PDF/A-3-Kopie mit eingebettetem Beleg-JSON |
| `evidence-json` | Beleg-Daten (Schema `evidence-v2`) |
| `article-markdown` | Textfassung (abgeleitet) |
| `mhtml`, `screenshot` | Bildschirmansicht, Bildschirmfoto |
| `wacz` | Web-Archiv (Original-Antworten des Servers) |
| `capture-log` | Erfassungsprotokoll |
| `capture-report` | Technischer Bericht |

Der Zeitstempel (`manifest.tsr`) deckt `manifest.json` ab und damit über die Prüfsummen jede gelistete Datei. Wer einzelne Dateien weitergibt, gibt `manifest.json` und `manifest.tsr` mit, sonst ist die Zeit nicht mehr belegt.

**`tdm`** hält fest, ob der Rechteinhaber Text und Data Mining maschinenlesbar vorbehalten hat (TDMRep: Datei, Kopfzeile, Meta-Tag; dazu `robots.txt`-Regeln für KI-Crawler), mit Fundstelle, geprüften Quellen und Zeitpunkt. Bei TDMRep ersetzt die Kopfzeile die Datei und das Meta-Tag beide; ein einziger Vorbehalt aus irgendeiner Quelle ergibt `reserved`. Die Kommandozeile fragt dafür nur den Server der gedruckten Seite, einmal je Lauf (abschaltbar mit `--no-tdm-check`).

Die genauen Felder beschreiben die JSON-Schemas im Ordner [`schema/`](../schema).

## 6. Schutzmaßnahmen

**Unverändertheit**
- **SHA-256** für jede Datei im Manifest. Das Manifest ist durch den **RFC-3161-Zeitstempel** gesichert; damit zeigt jede spätere Änderung auch nur eines Zeichens.
- **Kein Überschreiben:** Jede Datei wird mit „darf nicht existieren“ angelegt.

**Verwahrkette (Chain of Custody)**
- Jedes spätere Ereignis wird mit `print-to-pdf custody` angehängt: geprüft, exportiert, weitergegeben, erhalten, kopiert, geschwärzte Kopie, gelöscht, Notiz. Mit wem und von wem nur, wenn Sie es angeben.
- Jede Zeile enthält die SHA-256 der vorigen Zeile und ihre eigene. Eine geänderte, eingefügte oder umgestellte Zeile fällt bei `validate` auf; an eine beschädigte Kette wird nichts angehängt.
- **Zeitstempel je Ereignis** (ab Version 0.12): Jede Zeile bekommt einen eigenen RFC-3161-Zeitstempel über ihre SHA-256, abgelegt als `<Beleg>_custody/<Nummer>.tsr`; dieselbe Stelle wie beim Beleg. `validate` prüft, dass jeder Stempel genau zu seiner Zeile passt und dass die Zeiten nicht rückwärts laufen und nicht vor dem Zeitstempel des Belegs liegen. Eine Zeile lässt sich damit nicht nachträglich mit früherer Zeit umschreiben.
- **Quittung:** Beim Anhängen nennt das Werkzeug Prüfsumme und Zeitstempel des neuen Ereignisses. Geben Sie beides der Gegenseite (z. B. bei einer Übergabe). Ab 0.25 auch als Datei (`--receipt`): Zeile, ihre Prüfsumme, Prüfsumme der Kette bis dahin, Zeitstempel.
- **Übergabe und Empfang als Paar** (ab 0.25): `handed-over` nennt den Empfänger. `received` nennt Nummer und Prüfsumme der Übergabe, auf die es antwortet. Die Prüfung verlangt, dass diese Übergabe früher in derselben Kette steht und nur einmal empfangen wird. Offene Übergaben werden angezeigt. Empfänge aus älteren Versionen ohne diesen Bezug werden gezählt, nicht abgelehnt.
- **Was daraus entstand** (ab 0.25): Bei Export, Kopie und geschwärzter Kopie kann die Zeile die Prüfsumme des Ergebnisses nennen (`resultSha256`, bei einem Beleg die seines Manifests, dazu `resultCaptureId`). Wahlweise steht dort auch ein Ort in Worten (`location`), nie automatisch.
- **Verknüpfung mit der Akte** (ab 0.25): `case add` setzt die Kette in der Kopie mit `copied` fort. Das Ereignis `added` im Akten-Protokoll nennt Nummer und Prüfsumme dieser Zeile (`custodyHead`). Jedes weitere Verwahr-Ereignis eines Belegs in einer Akte erzeugt dort das Ereignis `custody` mit dem neuen Kopf. Damit verankern Akten-Protokoll, Merkle-Wurzel und Stempel auch die Ketten. `case check` meldet eine Kette, die danach gekürzt oder umgeschrieben wurde.
- **Mehrere Zeitstempelstellen** (ab 0.25): Mit `--timestamp-all` stempeln alle Stellen jedes Ereignis (`<Nummer>.2.tsr` …). Fehlende Stempel lassen sich mit `--stamp-missing` nachholen. Sie belegen nur, dass die Zeile spätestens dann bestand.
- **Rollen** (ab 0.25): In einer Akte können Rollen zugewiesen und entzogen werden (`role-assigned`, `role-revoked`). `case check` gibt Hinweise, wenn jemand in einer Rolle handelt, die er zu der Zeit nicht hatte. Rollen werden festgehalten und geprüft, aber nicht erzwungen.
- **Ablage** (ab 0.25): Eine Akte liegt als OCFL-1.1-Ablage vor (`ocfl/`, Layout 0003, SHA-256). Jeder Schritt ist eine neue Version; nichts Gespeichertes wird geändert. Verwahrzeilen eines Belegs in der Akte liegen als `custody/<n>.json` in seinem Objekt.
- **Gerät** (ab 0.25): Mit einem Geräteschlüssel (`device init`, SLH-DSA-SHA2-128s, mit Passwort verschlüsselt) nennt jede neue Zeile das Gerät und trägt eine Signatur daneben (`<Nummer>.dsig`, Text `print-to-pdf/device-signature`, Kennung und SHA-256 der Zeile). Schlüsselinhaber tragen Geräte bewusst in die Akte ein und sperren sie (`device-added`, `device-revoked`, je sofort mit dem Signaturschlüssel der Akte signiert; unverschlüsselte Akten können dafür einen eigenen Schlüssel haben). Was ein gesperrtes Gerät signiert hat, zählt nur, wenn ein Zeitstempel es vor die Sperre legt. Die Signatur beweist das Gerät, nicht die Person daran.
- **Grenze:** Werden die letzten Ereignisse **samt** ihren Stempeln gelöscht, sieht man das an der Kette allein nicht. Es zeigt sich aber, sobald jemand eine Quittung für ein späteres Ereignis vorlegt. `validate` nennt dafür die Zeit des letzten gestempelten Ereignisses. Ereignisse ohne Stempel (ältere Versionen, kein Netz, `--no-timestamp`) werden gezählt, nicht abgelehnt.

**Schutz der erfassenden Person**
- Im Beleg steht höchstens ein **Pseudonym** (`--collector`) und eine Beschreibung der genutzten virtuellen Identität (`--persona`), nie ein Klarname, nie die eigene IP-Adresse.
- Wer diese Angaben für ein Gericht festhalten muss, nutzt die **versiegelte interne Aufzeichnung** (`--private-record`). Sie liegt *neben* dem Ordner (Dateirechte nur für Sie) und enthält Rechner- und Benutzername, Zielordner, lokale Netzadressen, DNS-Server, Zeitzone und auf Wunsch Klarname und eigene IP (`--collector-name`, `--collector-ip`).
- Ins Manifest kommt nur ihr **SHA-256**. Ein zufälliger Zusatz (Salz) verhindert, dass man den Inhalt durch Ausprobieren errät. Der Ordner kann also weitergegeben werden, ohne die Person bloßzustellen. Legt man die Datei später vor, beweist der gestempelte Hash, dass sie zur Erfassungszeit so bestand. Die eigene öffentliche IP wird nie automatisch ermittelt.

**Zeit**
- Abrufzeit von einer amtlichen Zeitquelle (PTB), geschützt mit NTS. Fällt sie aus, wird das im Beleg vermerkt.
- Abgleich: Weichen Abrufzeit und Zeit des Zeitstempels um mehr als 10 Minuten ab, warnt das Werkzeug.

**Qualifizierter Zeitstempel**
- Prüfung gegen die signierten **EU-Vertrauenslisten**. Vertrauensanker sind die im **Amtsblatt der EU** veröffentlichten Schlüssel; Schlüsselwechsel werden über die Übergangslisten der Kommission nachvollzogen.
- Maßgeblich ist der Status **zum Zeitpunkt des Stempels**.
- Eine abgelaufene Liste zählt nie als Bestätigung.

**Herkunft**
- Netzbelege aus Chromes eigener Verbindung: Server-IP, Weiterleitungen, TLS-Version und Zertifikatskette mit Prüfsummen.
- DNS-Abfrage zum Abgleich.

**Keine Beeinflussung der Seite**
- Es wird nichts angeklickt, nichts zugestimmt und keine Schranke umgangen (Zustimmungsfenster, Bezahlschranke, CAPTCHA, Bot-Abwehr).
- Erkannte Bot-Abwehrseiten werden gemeldet und im Beleg vermerkt.
- Der Werbefilter sperrt Anfragen und blendet Flächen aus; er verändert keinen Text und fügt keinen Code ein.

**Datenschutz**
- Die eigene IP-Adresse erscheint nicht im Beleg; steht sie in einer Adresse, wird sie ersetzt.
- In den Netzbelegen werden Cookie-Werte, gespiegelte Client-Adressen und private Server-Adressen geschwärzt.
- Das Erfassungsprotokoll enthält keine Benutzer- oder Rechnernamen und keine Pfade.

**Isolation**
- Die Kommandozeile nutzt je Seite einen frischen Kontext.
- Chromes Sandbox wird nie abgeschaltet.
- Text wird in einer abgeschotteten Kopie der Seite gelesen.

**Nachvollziehbare Lieferkette**
- Offener Quelltext mit Stückliste (SBOM) und Lizenzliste je Release.
- Fest vorgegebene Prüfwerkzeuge (veraPDF-Image per Digest).
- `references.json` mit Stand und Prüfdatum aller übernommenen Daten.

## 7. Was ein Beleg zeigt – und was nicht

**Ein Beleg zeigt:**
- dass der genannte Server diese Inhalte **an dieses Werkzeug** zur angegebenen Zeit geliefert hat;
- dass die Dateien **seit dem Zeitstempel unverändert** sind, sofern Prüfsummen und Zeitstempel stimmen;
- mit welchem Verfahren, welcher Version und welchen Einstellungen das geschah.

**Ein Beleg zeigt nicht:**
- **dass der Inhalt wahr ist.** Gesichert ist, was veröffentlicht war, nicht ob es stimmt.
- **was andere Menschen gesehen haben.** Seiten können je nach Land, Sprache, Gerät, Anmeldung, Cookie-Wahl oder Zufall (A/B-Tests) anders aussehen. Die Kommandozeile sieht eine Seite ohne Anmeldung und ohne Cookies.
- **dass die Seite vorher oder nachher genauso aussah.** Ein Beleg betrifft genau einen Zeitpunkt.
- **die Bildschirmansicht** im PDF. Das PDF ist die **Druckansicht**, die die Seite für den Druck vorsieht; Bildschirmansicht und Bildschirmfoto sind ergänzend.
- **Werbung.** Gesperrte Werbung und Tracker fehlen absichtlich. Was gesperrt wurde, steht im Beleg (`adBlocking`).
- **Inhalte hinter Schranken.** Zeigt die Seite ein Zustimmungsfenster, eine Bezahlschranke oder eine Bot-Abwehr, zeigt der Beleg genau das.
- **sicher den Server hinter einem Dienst wie einem CDN.** Die Server-IP ist die Gegenstelle der Verbindung; bei Inhaltsnetzen oder Proxys ist das nicht der Ursprungsserver. Über einen Proxy im eigenen Netz steht dort `REDACTED-PRIVATE`.
- **welche Adresse der Browser per DNS bekam.** Die DNS-Abfrage ist eine eigene, nachträgliche Abfrage; Chrome kann einen anderen DNS-Dienst nutzen.
- **ob eine automatische Auswertung erlaubt ist.** `tdm` hält nur maschinenlesbare Vorbehalte fest (TDMRep, `robots.txt`). „Nichts gefunden“ heißt nicht „erlaubt“: Ein Vorbehalt kann auch in Nutzungsbedingungen stehen, und Ausnahmen etwa für die Forschung (§ 60d UrhG) hängen vom Zweck ab.
- **eine rechtliche Bewertung.** Mit den Standardstellen (DigiCert, Sectigo) ist der Zeitstempel nicht qualifiziert. Nur ein qualifizierter Zeitstempel hat in der EU die gesetzliche Vermutung der Richtigkeit von Zeit und Unversehrtheit (eIDAS Art. 41 Abs. 2). Über die Beweiskraft entscheidet im Streitfall das Gericht.
- **was nach der Erfassung mit dem Beleg geschah**, außer dem, was in der Verwahrkette steht. Kopien und Weitergaben ohne `print-to-pdf custody` sind nicht erfasst. Ereignisse, die samt ihren Zeitstempeln am Ende gelöscht wurden, zeigt die Kette allein nicht; dafür gibt es die Quittungen.
- **ob eine Adresse undurchsichtige Kennungen trägt.** Bot-Abwehrseiten hängen manchmal kodierte Werte an; erkannte IP-Adressen werden geschwärzt, andere Kennungen nicht.

Die **Textfassung** (`.md`), Seitendaten und Kennungen sind maschinell abgeleitet und dienen der Arbeit. Ein Datum, das nur aus dem Seitentext gelesen wurde, ist als weniger verlässlich gekennzeichnet (`confidence: low`).

## 8. Fehlerquellen und wie sie sichtbar werden

| Fehlerquelle | Wie sie sichtbar wird |
|---|---|
| Falsche Rechneruhr | Abgleich mit PTB (`retrieval.clock`); Warnung, wenn Abrufzeit und Zeitstempel weit auseinanderliegen. |
| Zeitserver nicht erreichbar | `clock.method` = `ntp` oder `system`, mit Grund. |
| Seite noch nicht fertig geladen | Warten und Scrollen im Protokoll; bei sehr langen Seiten können unten Bilder fehlen. |
| Bot-Abwehr, Zustimmungsfenster, Bezahlschranke | Warnung beim Speichern, Vermerk im Beleg (`notes`); die Medienliste zeigt bekannte Fälle. |
| Werbefilter sperrt zu viel | Zahl gesperrter Anfragen im Beleg; Vergleich mit `--no-adblock` möglich. |
| PDF ist kein gültiges PDF/A | Ergebnis der veraPDF-Prüfung im Beleg; „nicht geprüft“, wenn kein Prüfer da war. |
| Zeitstempelstelle nicht erreichbar | Warnung; der Beleg ist vollständig, nur `manifest.tsr` fehlt. |
| Vertrauensliste nicht erreichbar oder abgelaufen | `trustedList.outcome` = `unavailable` bzw. `list-expired`; die Stufe fällt zurück. |
| Datei nachträglich verändert, gelöscht oder hinzugefügt | `print-to-pdf validate` bzw. Prüfung nach Abschnitt 9. |
| Veraltete Referenzdaten im Werkzeug | `print-to-pdf --version` zeigt den Stand; Warnung bei lange überfälliger Prüfung. |
| Fehler im Werkzeug selbst | Tests, Prüfungen und Testbericht je Release (Abschnitt 10); offener Quelltext. |

## 9. Prüfung durch Dritte, Schritt für Schritt

Alle Schritte gehen **ohne print-to-pdf**, mit frei verfügbaren Werkzeugen. Die Befehle laufen im Beleg-Ordner. (`jq` liest JSON; `shasum -a 256` heißt unter Linux auch `sha256sum`.)

**1. Sind alle Dateien unverändert?**

```bash
jq -r '.files[] | "\(.sha256)  \(.path)"' manifest.json | shasum -a 256 -c
```

Jede Zeile muss `OK` zeigen.

**2. Gab es das Manifest zum genannten Zeitpunkt?**

```bash
openssl ts -verify -data manifest.json -in manifest.tsr -CAfile /etc/ssl/cert.pem
openssl ts -reply -in manifest.tsr -text | grep -i "time stamp"
```

`Verification: OK` bestätigt den Zeitstempel; die zweite Zeile zeigt die Zeit. Unter Linux ist die Datei mit den Wurzelzertifikaten meist `/etc/ssl/certs/ca-certificates.crt`. Bei qualifizierten Stellen mit EU-Wurzel nimmt man das Zertifikat aus der Vertrauensliste:

```bash
jq -r .timestamp.anchorCertificate manifest.tsr.json > anker.pem
openssl ts -verify -data manifest.json -in manifest.tsr -CAfile anker.pem -partial_chain
```

Wurde mit `--timestamp-all` erfasst, liegen weitere Zeitstempel daneben (`manifest.2.tsr`, `manifest.3.tsr` …), jeweils von einer anderen Stelle über **dieselbe** Datei `manifest.json`. Jeder wird genauso geprüft (`-in manifest.2.tsr`). Mehrere unabhängige Stellen machen den Beleg unabhängig davon, ob später eine Stelle unzuverlässig wird oder ihr Zertifikat zurückgezogen wird.

**3. War die Zeitstempelstelle qualifiziert?** In `manifest.tsr.json` stehen Land, Liste, Anbieter und Dienst. Das lässt sich im eIDAS-Dashboard der EU-Kommission (<https://eidas.ec.europa.eu/efda/>) nachsehen, oder mit `print-to-pdf validate`, das die signierten Listen erneut prüft.

**4. Ist das PDF ein gültiges PDF/A?** Mit veraPDF, dem Referenzprüfer der PDF Association:

```bash
docker run --rm --network none -v "$PWD":/data:ro verapdf/cli@sha256:33c75662a7e35b4984b1debb67b6be92aaa7831137d3b78f555f67662f8e2733 --flavour 2u /data/<datei>_pdfa2u.pdf
```

Die Stufe (`2u`, `2a`, `2b`) steht im Dateinamen. Das Image ist dasselbe, das das Werkzeug nutzt (veraPDF 1.30.4, festgelegt per Digest). In der Ausgabe muss `isCompliant="true"` stehen.

**5. Ist das Web-Archiv in Ordnung?** Mit py-wacz (`pip install wacz`):

```bash
wacz validate -f <datei>.wacz
```

Abspielen geht mit ReplayWeb.page (<https://replayweb.page>), auch ohne Internetverbindung.

`wacz validate` prüft den Aufbau und alle Prüfsummen im Archiv; bei einem signierten Archiv meldet es „Has signature“. Die Option `--verify-auth` von py-wacz (0.6.0) kennt nur den Domain-Modus mit Zertifikat und meldet bei unserer Signatur im **anonymen Modus** einen Fehler. Das heißt nicht, dass die Signatur falsch ist. Die Signatur prüfen `print-to-pdf validate <Ordner>` und ReplayWeb.page; beide rechnen nach demselben Verfahren (ECDSA P-384 mit SHA-256).

Ist das Web-Archiv **signiert** (`--wacz-key`, Standard „WACZ Signing and Verification 0.1.0“, anonymer Modus), zeigt ReplayWeb.page die Signatur und den öffentlichen Schlüssel an. Wem der Schlüssel gehört, sagt die Signatur allein nicht: Man vergleicht seine Prüfsumme mit dem Schlüssel, den das Team veröffentlicht hat, und mit `webArchive.signedWith.publicKeySha256` im Beleg-JSON:

```bash
unzip -p <datei>.wacz datapackage-digest.json | jq -r .signedData.publicKey | base64 -d | shasum -a 256
```

**6. Welches Zertifikat hatte der Server?**

```bash
jq -r '.network.tls.certificates[0].pem' <datei>.json > server.pem
openssl x509 -in server.pem -noout -subject -issuer -dates -fingerprint -sha256
```

Mit dem SHA-256-Fingerabdruck lässt sich das Zertifikat in öffentlichen Certificate-Transparency-Protokollen suchen, z. B. bei <https://crt.sh>.

**7. Wie wurde erfasst?** `capture-log.json` zeigt jeden Schritt mit Zeit und Ergebnis, die Version des Werkzeugs, Browser, Betriebssystem und Einstellungen. Mit derselben Version und denselben Einstellungen lässt sich das Verfahren wiederholen. Das Ergebnis kann abweichen, wenn sich die Seite geändert hat.

**8. Ist die Verwahrkette unversehrt?** Am einfachsten mit `print-to-pdf validate`. Von Hand: Jede Zeile von `…_custody.jsonl` ist JSON; `sha256` ist die SHA-256 der Zeile ohne dieses Feld (gleiche Reihenfolge der Felder, ohne Leerzeichen), `prev` die SHA-256 der vorigen Zeile genau wie geschrieben. Die erste Zeile nennt die SHA-256 von `manifest.json`:

```bash
shasum -a 256 manifest.json
head -1 ../<Beleg>_custody.jsonl | jq -r .manifestSha256
```

Eigener Hash einer Zeile (hier Zeile 2) und Verweis auf die vorige:

```bash
sed -n 2p ../<Beleg>_custody.jsonl | jq -cj 'del(.sha256)' | shasum -a 256
sed -n 2p ../<Beleg>_custody.jsonl | jq -r .sha256
sed -n 1p ../<Beleg>_custody.jsonl | tr -d '\n' | shasum -a 256
sed -n 2p ../<Beleg>_custody.jsonl | jq -r .prev
```

Zeitstempel eines Ereignisses (hier Ereignis 2), über die Zeile ohne Zeilenumbruch:

```bash
sed -n 2p ../<Beleg>_custody.jsonl | tr -d '\n' > zeile2
openssl ts -verify -data zeile2 -in ../<Beleg>_custody/2.tsr -CAfile /etc/ssl/cert.pem
```

**9. Gehört eine vorgelegte interne Aufzeichnung zum Beleg?**

```bash
shasum -a 256 ../<Beleg>_private.json
jq -r .privateRecord.sha256 manifest.json
```

Beide Werte müssen gleich sein.

## 10. Prüfung des Werkzeugs

Jede Version wird vor der Veröffentlichung geprüft:
- automatische Tests (mehrere hundert) für alle Teile, darunter Fälschungs- und Zufallstests der Signaturprüfung;
- Typprüfung;
- Stückliste (SBOM) und Lizenzliste;
- Prüfung der Referenzdaten (`npm run refs:check`, höchstens 7 Tage vor dem Release);
- Prüfung der Rechtsrahmen-Profile (`npm run legal:check`): Alter der letzten Prüfung, Prüfumfang und Erreichbarkeit der amtlichen Quellen;
- eine öffentliche **Medienliste** mit über 100 Quellen aus allen Kontinenten und ihrem Prüfergebnis ([`media.md`](media.md)).

Jedem Release liegt ein **Testbericht** (`test-report.md`) bei, mit Prüfsumme in `SHA256SUMS.txt`.

**Laufende Prüfung (ab Version 0.13):** Bei jeder Änderung laufen alle Tests, die Typprüfung, der Build und die Prüfung der Stückliste automatisch auf Linux, macOS und Windows (GitHub Actions), dazu ein Ende-zu-Ende-Test mit echtem Browser. Monatlich werden die Referenzdaten live geprüft und die Signaturprüfung mit 20 000 zufällig veränderten Listen getestet.

**Herkunft der Release-Dateien:** Release-Dateien werden ab Version 0.13 in GitHub Actions gebaut und mit einem signierten Herkunftsnachweis versehen (*build provenance*, Sigstore). Prüfen:

```bash
gh attestation verify evidence-pdf-chrome-extension-vX.Y.Z.zip --repo raimurokko/print-to-pdf \
  --signer-workflow raimurokko/print-to-pdf/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

Die beiden letzten Angaben legen fest, welcher Workflow dieses Projekts die Datei gebaut haben muss und aus welcher Version. Ohne sie würde ein Nachweis aus jedem anderen Workflow des Projekts genügen.

**Reproduzierbar:** Das Zip der Erweiterung lässt sich aus dem Quelltext Byte für Byte nachbauen (feste Reihenfolge, feste Zeit aus dem Commit, ohne Kompression):

```bash
git checkout vX.Y.Z && npm ci && npm run build
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run pack -- nachbau.zip
shasum -a 256 nachbau.zip
```

Die Prüfsumme muss mit der in `SHA256SUMS.txt` übereinstimmen.

## 11. Bezug zu Normen und Regeln

| Norm, Regel | Bezug |
|---|---|
| ISO/IEC 27037 | Leitlinien für digitale Beweise; Grundsätze in Abschnitt 3. Keine Zertifizierung. |
| ISO 19005 (PDF/A) | Archivformat der Sicherung (PDF/A-2, Kopie PDF/A-3). |
| ISO 28500 (WARC), WACZ | Format des Web-Archivs. |
| RFC 3161, RFC 5816 | Zeitstempel über das Manifest. |
| RFC 8915 (NTS) | Geschützte Zeitabfrage. |
| eIDAS (VO (EU) Nr. 910/2014), Art. 41 | Rechtswirkung qualifizierter elektronischer Zeitstempel. |
| ETSI EN 319 422, ETSI TS 119 612 | Erklärung „qualifiziert“ im Zeitstempel; Aufbau der Vertrauenslisten. |
| TLP 2.0 (FIRST) | Kennzeichnung für die Weitergabe. |
| Berkeley Protocol on Digital Open Source Investigations (OHCHR, UC Berkeley 2022) | Leitfaden für digitale Open-Source-Ermittlungen; Zuordnung unten. |

print-to-pdf erhebt **keinen** Anspruch auf eine Zertifizierung nach diesen Normen. Es nutzt sie als Maßstab.

### Bezug zum Berkeley Protocol

Das **Berkeley Protocol on Digital Open Source Investigations** (Büro des UN-Hochkommissars für Menschenrechte und Human Rights Center der UC Berkeley, 2022) beschreibt, wie digitale, öffentlich zugängliche Informationen für Ermittlungen zu Menschenrechtsverletzungen, Völkerstrafrecht und ähnlichen Fällen erhoben werden. Es teilt eine Ermittlung in Phasen. print-to-pdf deckt einen Teil davon ab:

| Phase im Berkeley Protocol | Beitrag von print-to-pdf |
|---|---|
| Online-Recherche (online inquiry) | keiner; das Finden der Quellen liegt bei Ihnen. |
| Vorprüfung (preliminary assessment) | Themen und Schlagworte (`--topic`, `--tag`) und die Kennzeichnung (TLP, Admiralty Code) halten die erste Einschätzung fest. |
| **Erhebung (collection)** | Kern des Werkzeugs: Seite mit Adresse, Zeit, Server, Verbindung und Verfahren sichern; Erfassungsprotokoll und technischer Bericht im Aufbau von Annex IV; Pseudonym und virtuelle Identität; Klarname und eigene IP nur versiegelt. |
| **Sicherung (preservation)** | Prüfsummen, Manifest, Zeitstempel (auf Wunsch qualifiziert), PDF/A, Web-Archiv; Beleg-Ordner, die nie verändert werden. |
| Überprüfung (verification) | Hilfen, keine Entscheidung: Netzbelege (Server, Zertifikat, DNS), Seitendaten (Datum, Autorinnen, Herausgeber), Bildschirmansicht. Die Prüfung auf Echtheit des Inhalts bleibt Ihre Aufgabe. |
| Auswertung (investigative analysis) | Textfassung und maschinenlesbare Daten für Ihre eigene Auswertung; keine Auswertung durch das Werkzeug. |

Das Protokoll verlangt außerdem, den Umgang mit Belegen lückenlos zu dokumentieren (Chain of Custody). Für die Erfassung leisten das Erfassungsprotokoll, Manifest und Zeitstempel. Für spätere Handlungen gibt es die Verwahrkette `…_custody.jsonl` (Abschnitt 6, mit ihrer Grenze).

Zur **digitalen Sicherheit der Recherchierenden**: Die Kommandozeile lädt Seiten ohne Anmeldung und ohne Cookies. Sie verbirgt aber nicht die eigene IP-Adresse gegenüber der Zielseite; dafür sind eigene Netzwege nötig.

