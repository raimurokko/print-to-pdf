/**
 * What: All texts the command-line tool prints, in German and US English.
 * Why: The tool is used in both languages; one table keeps them complete.
 * Security/quality: Values from outside (addresses, error texts) are passed in
 *   as arguments and printed as plain text; nothing is interpreted.
 */
import type { Locale } from '@print-to-pdf/core';

/** Texts of the command-line tool. */
export interface CliMessages {
  readonly usage: string;
  readonly noInput: string;
  readonly cannotRead: (file: string, reason: string) => string;
  readonly noUrls: string;
  readonly cannotCreateFolder: (folder: string, reason: string) => string;
  readonly skippedLine: (line: number, text: string) => string;
  readonly badTimeout: string;
  readonly chromeMissing: (reason: string) => string;
  readonly saving: (index: number, total: number, url: string) => string;
  readonly saved: (file: string) => string;
  readonly failed: (reason: string) => string;
  readonly summary: (ok: number, failed: number, folder: string) => string;
  readonly failedHeading: string;
  readonly timedOut: (seconds: number) => string;
  readonly httpError: (status: number) => string;
  readonly filtersLoading: string;
  readonly filtersReady: (fetchedAt: string) => string;
  readonly filtersStale: (fetchedAt: string) => string;
  readonly filtersUnavailable: (reason: string) => string;
  readonly filtersOff: string;
  readonly blockedCount: (count: number) => string;
}

const de: CliMessages = {
  usage: [
    'Aufruf: print-to-pdf [Optionen] <linkliste.txt>',
    '        print-to-pdf [Optionen] -        (Liste von der Standardeingabe)',
    '',
    'Speichert jede Adresse der Liste als Beleg-PDF mit JSON-Datei.',
    'Eine Adresse pro Zeile. Leere Zeilen und Zeilen mit # werden übersprungen.',
    '',
    'Optionen:',
    '  --timeout <Sekunden>  Zeitlimit je Seite (Standard: 60)',
    '  --lang <de|en>        Sprache für Ausgabe und PDF (Standard: aus LANG)',
    '  --out, -o <Ordner>    Zielordner (Standard: ~/Downloads;',
    '                        auch über die Variable PRINT_TO_PDF_OUT)',
    '  --no-adblock          Werbung nicht herausfiltern (Seite wie geliefert)',
    '  --chrome <Pfad>       Pfad zu Chrome (Standard: installiertes Google Chrome)',
    '  --help                Diese Hilfe',
    '  --version             Version anzeigen',
    '',
    'Hinweis: Ohne Anmeldung und Cookies. Cookie-Banner oder Bezahlschranken',
    'können im PDF erscheinen. Dafür die Chrome-Erweiterung nutzen.',
  ].join('\n'),
  noInput: 'Bitte eine Linkliste angeben. Hilfe: print-to-pdf --help',
  cannotRead: (file, reason) => `Die Datei „${file}“ kann nicht gelesen werden: ${reason}`,
  noUrls: 'Die Liste enthält keine gültige Adresse (http oder https).',
  cannotCreateFolder: (folder, reason) => `Der Ordner „${folder}“ kann nicht angelegt werden: ${reason}`,
  skippedLine: (line, text) => `Zeile ${line} übersprungen (keine http- oder https-Adresse): ${text}`,
  badTimeout: 'Das Zeitlimit muss eine Zahl von Sekunden zwischen 5 und 600 sein.',
  chromeMissing: (reason) => `Chrome konnte nicht gestartet werden: ${reason}\nTipp: Pfad mit --chrome angeben.`,
  saving: (i, n, url) => `[${i}/${n}] ${url}`,
  saved: (file) => `      gespeichert: ${file}`,
  failed: (reason) => `      FEHLER: ${reason}`,
  summary: (ok, failed, folder) => `Fertig: ${ok} gespeichert, ${failed} fehlgeschlagen. Ordner: ${folder}`,
  failedHeading: 'Fehlgeschlagen:',
  timedOut: (s) => `Zeitlimit von ${s} Sekunden überschritten`,
  httpError: (status) => `Der Server antwortete mit Status ${status}`,
  filtersLoading: 'Werbefilter: Listen werden geladen (höchstens einmal pro Woche) …',
  filtersReady: (at) => `Werbefilter: an (Listen vom ${at})`,
  filtersStale: (at) => `Werbefilter: an, aber Listen veraltet (vom ${at}); Aktualisierung fehlgeschlagen`,
  filtersUnavailable: (reason) => `Werbefilter: nicht verfügbar (${reason}). Es wird ohne Filter gespeichert.`,
  filtersOff: 'Werbefilter: aus',
  blockedCount: (n) => `      Werbung/Tracker blockiert: ${n}`,
};

const en: CliMessages = {
  usage: [
    'Usage: print-to-pdf [options] <link-list.txt>',
    '       print-to-pdf [options] -          (read the list from standard input)',
    '',
    'Saves every address in the list as an evidence PDF with a JSON file.',
    'One address per line. Empty lines and lines starting with # are skipped.',
    '',
    'Options:',
    '  --timeout <seconds>   Time limit per page (default: 60)',
    '  --lang <de|en>        Language for output and PDF (default: from LANG)',
    '  --out, -o <folder>    Output folder (default: ~/Downloads;',
    '                        also set by the variable PRINT_TO_PDF_OUT)',
    '  --no-adblock          Do not filter out adverts (page as delivered)',
    '  --chrome <path>       Path to Chrome (default: installed Google Chrome)',
    '  --help                Show this help',
    '  --version             Show the version',
    '',
    'Note: No sign-in and no cookies. Cookie banners or paywalls may appear',
    'in the PDF. Use the Chrome extension for those pages.',
  ].join('\n'),
  noInput: 'Please name a link list. Help: print-to-pdf --help',
  cannotRead: (file, reason) => `Cannot read the file "${file}": ${reason}`,
  noUrls: 'The list has no valid address (http or https).',
  cannotCreateFolder: (folder, reason) => `Cannot create the folder "${folder}": ${reason}`,
  skippedLine: (line, text) => `Skipped line ${line} (not an http or https address): ${text}`,
  badTimeout: 'The time limit must be a number of seconds between 5 and 600.',
  chromeMissing: (reason) => `Could not start Chrome: ${reason}\nTip: give the path with --chrome.`,
  saving: (i, n, url) => `[${i}/${n}] ${url}`,
  saved: (file) => `      saved: ${file}`,
  failed: (reason) => `      ERROR: ${reason}`,
  summary: (ok, failed, folder) => `Done: ${ok} saved, ${failed} failed. Folder: ${folder}`,
  failedHeading: 'Failed:',
  timedOut: (s) => `Time limit of ${s} seconds exceeded`,
  httpError: (status) => `The server answered with status ${status}`,
  filtersLoading: 'Ad filter: loading lists (at most once a week) …',
  filtersReady: (at) => `Ad filter: on (lists from ${at})`,
  filtersStale: (at) => `Ad filter: on, but lists are old (from ${at}); update failed`,
  filtersUnavailable: (reason) => `Ad filter: not available (${reason}). Saving without filter.`,
  filtersOff: 'Ad filter: off',
  blockedCount: (n) => `      Adverts/trackers blocked: ${n}`,
};

/**
 * What: Returns the texts for a locale.
 * Why: Keeps the lookup in one place.
 * Security/quality: Unknown values fall back to German.
 */
export function cliMessages(locale: Locale): CliMessages {
  return locale === 'en' ? en : de;
}
