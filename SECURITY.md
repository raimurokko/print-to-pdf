# Sicherheit · Security

**Deutsch:** Bitte melden Sie Sicherheitslücken nicht öffentlich als Issue, sondern über „Report a vulnerability“ (GitHub Security Advisories) in diesem Repository. Wir antworten so bald wie möglich.

**English:** Please do not report security problems as public issues. Use "Report a vulnerability" (GitHub Security Advisories) in this repository instead. We will answer as soon as we can.

## Was das Werkzeug schützt · What the tool protects

- Titel und Adressen von Webseiten werden vor dem Einsetzen in Kopf- und Fußzeile HTML-maskiert. · Page titles and addresses are HTML-escaped before they go into the header and footer.
- Dateinamen enthalten keine Pfadtrenner, Steuer- oder Richtungszeichen und keine reservierten Windows-Namen. · File names contain no path separators, control or direction characters, and no reserved Windows names.
- Benutzername und Passwort in Adressen werden nie gedruckt oder gespeichert. · User names and passwords in addresses are never printed or stored.
- Keine Telemetrie. · No telemetry.
- Die Kommandozeile lädt außer den zu speichernden Seiten nur Werbefilterlisten von einer festen Adresse (`raw.githubusercontent.com/ghostery/adblocker/…`), höchstens einmal pro Woche; abschaltbar mit `--no-adblock`. Aus den Listen werden nur Sperr- und Ausblende-Regeln übernommen, nie Skripte. · Besides the pages to save, the command line only downloads ad-filter lists from one fixed address (`raw.githubusercontent.com/ghostery/adblocker/…`), at most once a week; switch off with `--no-adblock`. Only blocking and hiding rules are taken from the lists, never scripts.
