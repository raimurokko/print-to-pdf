/**
 * What: German and US English texts for search, selectors and the case
 *   report.
 * Why: Kept apart from the main text table so these commands can grow
 *   without touching it; same rules: plain language, both languages
 *   complete (the type makes a missing text a compile error).
 * Security/quality: Values from outside (titles, addresses, page text) are
 *   passed in as arguments and printed as plain text; page text is cleaned
 *   of control characters before it gets here (see search.ts).
 */
import type { Locale, SelectorKind } from '@print-to-pdf/core';
import { NOT_REAL } from './messages.ts';

/** Texts of the collection commands. */
export interface CollectionMessages {
  readonly searchHeader: (count: number, query: string, where: string) => string;
  readonly searchNone: (query: string, searched: number) => string;
  readonly searchHit: (n: number, title: string, url: string, time: string) => string;
  readonly searchSnippet: (text: string) => string;
  readonly searchFolder: (folder: string) => string;
  readonly searchSelectors: (values: string) => string;
  readonly skipped: (id: string, reason: string) => string;
  readonly skipReason: Readonly<Record<string, string>>;
  readonly problem: (reason: 'encrypted' | 'not-found' | 'no-fts' | 'broken-case' | 'bad-selectors' | 'not-real', detail: string) => string;
  readonly badQuery: (reason: string, detail: string) => string;
  readonly selectorsNone: string;
  readonly selectorsHeader: (count: number) => string;
  readonly selectorLine: (value: string, kind: SelectorKind, addedAt: string) => string;
  readonly selectorsAdded: (count: number) => string;
  readonly selectorsRemoved: (count: number) => string;
  readonly selectorUnknown: (value: string) => string;
  readonly selectorsPrivate: string;
  readonly kinds: Readonly<Record<SelectorKind, string>>;
  readonly reportWritten: (file: string, members: number, sha256: string) => string;
  readonly reportCheckFailed: string;
  readonly reportPdfA: (target: string, validated: boolean) => string;
  readonly reportNeedsChrome: (reason: string) => string;
  readonly encryptKeepsReports: string;
}

const de: CollectionMessages = {
  searchHeader: (count, query, where) => `${count} Treffer für „${query}“ in ${where}:`,
  searchNone: (query, searched) => `Keine Treffer für „${query}“ (${searched} Beleg(e) durchsucht).`,
  searchHit: (n, title, url, time) => `${String(n).padStart(3)}. ${title}\n     ${url}\n     erfasst ${time}`,
  searchSnippet: (text) => `     … ${text}`,
  searchFolder: (folder) => `     Ordner: ${folder}`,
  searchSelectors: (values) => `     Selektoren: ${values}`,
  skipped: (id, reason) => `Hinweis: ${id} nicht durchsucht (${reason}).`,
  skipReason: { 'no-manifest': 'kein Manifest', changed: 'eine Datei passt nicht mehr zum Manifest', unreadable: 'nicht lesbar', 'not-in-case': 'liegt in der Akte, steht aber nicht im Protokoll', missing: 'fehlt in der Akte' },
  problem: (reason, detail) =>
    ({
      encrypted: `Diese Akte ist verschlüsselt. Bitte zuerst mit „case open“ in einen eigenen Ordner öffnen und dort arbeiten: ${detail}`,
      'not-found': `Ordner nicht gefunden oder nicht lesbar: ${detail}`,
      'no-fts': `Die Volltextsuche ist in dieser Node-Version nicht verfügbar (SQLite ohne FTS5). Bitte Node 24 oder neuer nutzen. (${detail})`,
      'broken-case': `Die Akte ist beschädigt oder unvollständig; bitte „case check“ ausführen: ${detail}`,
      'bad-selectors': `selectors.json ist ungültig oder gehört zu einer anderen Akte: ${detail}`,
      'not-real': NOT_REAL.de(detail),
    })[reason],
  badQuery: (reason, detail) =>
    ({
      empty: 'Bitte einen Suchbegriff mit Buchstaben oder Ziffern angeben.',
      'too-long': 'Der Suchbegriff oder Selektor ist zu lang.',
      control: 'Der Suchbegriff oder Selektor enthält Steuerzeichen.',
      'too-many': 'Zu viele Wörter oder Selektoren.',
      'bad-file': 'selectors.json ist ungültig.',
    }[reason] ?? reason) + (detail === '' ? '' : ` (${detail})`),
  selectorsNone: 'Diese Akte hat noch keine Selektoren. Hinzufügen: case selectors <Akte> add <Wert …>',
  selectorsHeader: (count) => `${count} Selektor(en):`,
  selectorLine: (value, kind, addedAt) => `  ${value}  [${de.kinds[kind]}, seit ${addedAt}]`,
  selectorsAdded: (count) => `${count} Selektor(en) hinzugefügt.`,
  selectorsRemoved: (count) => `${count} Selektor(en) entfernt.`,
  selectorUnknown: (value) => `Nicht in der Liste: ${value}`,
  selectorsPrivate: 'Hinweis: Die Selektoren liegen in selectors.json in diesem Akten-Ordner (nur für Sie lesbar). Wird die Akte verschlüsselt, werden sie mitverschlüsselt.',
  kinds: { term: 'Begriff', cve: 'CVE', cwe: 'CWE', attack: 'ATT&CK', hash: 'Hash', ip: 'IP-Adresse', domain: 'Domain' },
  reportWritten: (file, members, sha256) => `Fallbericht mit ${members} Beleg(en) gespeichert: ${file}\nSHA-256 ${sha256}`,
  reportCheckFailed: 'Achtung: Die Prüfung der Akte ist NICHT bestanden. Der Bericht nennt die Befunde auf dem Deckblatt.',
  reportPdfA: (target, validated) => `PDF/A-${target}${validated ? ' (geprüft)' : ' (nicht geprüft, kein Prüfprogramm)'}`,
  reportNeedsChrome: (reason) => `Für den Fallbericht wird Google Chrome gebraucht: ${reason}`,
  encryptKeepsReports: 'Hinweis: Fallberichte (case-report_….pdf) werden nicht mit verschlüsselt. Sie bleiben im Klartext-Ordner. Bitte selbst sicher aufbewahren oder löschen; sie lassen sich nach case open jederzeit neu erstellen. Die Selektoren (selectors.json) sind mitverschlüsselt.',
};

const en: CollectionMessages = {
  searchHeader: (count, query, where) => `${count} hit(s) for "${query}" in ${where}:`,
  searchNone: (query, searched) => `No hits for "${query}" (${searched} capture(s) searched).`,
  searchHit: (n, title, url, time) => `${String(n).padStart(3)}. ${title}\n     ${url}\n     captured ${time}`,
  searchSnippet: (text) => `     … ${text}`,
  searchFolder: (folder) => `     Folder: ${folder}`,
  searchSelectors: (values) => `     Selectors: ${values}`,
  skipped: (id, reason) => `Note: ${id} not searched (${reason}).`,
  skipReason: { 'no-manifest': 'no manifest', changed: 'a file no longer matches the manifest', unreadable: 'not readable', 'not-in-case': 'lies in the case but is not in the log', missing: 'missing from the case' },
  problem: (reason, detail) =>
    ({
      encrypted: `This case is encrypted. Please open it into its own folder with "case open" first and work there: ${detail}`,
      'not-found': `Folder not found or not readable: ${detail}`,
      'no-fts': `Full-text search is not available in this Node version (SQLite without FTS5). Please use Node 24 or newer. (${detail})`,
      'broken-case': `The case is damaged or incomplete; please run "case check": ${detail}`,
      'bad-selectors': `selectors.json is not valid or belongs to another case: ${detail}`,
      'not-real': NOT_REAL.en(detail),
    })[reason],
  badQuery: (reason, detail) =>
    ({
      empty: 'Please give a search term with letters or digits.',
      'too-long': 'The search term or selector is too long.',
      control: 'The search term or selector contains control characters.',
      'too-many': 'Too many words or selectors.',
      'bad-file': 'selectors.json is not valid.',
    }[reason] ?? reason) + (detail === '' ? '' : ` (${detail})`),
  selectorsNone: 'This case has no selectors yet. Add some: case selectors <case> add <value …>',
  selectorsHeader: (count) => `${count} selector(s):`,
  selectorLine: (value, kind, addedAt) => `  ${value}  [${en.kinds[kind]}, since ${addedAt}]`,
  selectorsAdded: (count) => `${count} selector(s) added.`,
  selectorsRemoved: (count) => `${count} selector(s) removed.`,
  selectorUnknown: (value) => `Not in the list: ${value}`,
  selectorsPrivate: 'Note: the selectors are kept in selectors.json in this case folder (readable only by you). When the case is encrypted, they are encrypted along.',
  kinds: { term: 'term', cve: 'CVE', cwe: 'CWE', attack: 'ATT&CK', hash: 'hash', ip: 'IP address', domain: 'domain' },
  reportWritten: (file, members, sha256) => `Case report with ${members} capture(s) saved: ${file}\nSHA-256 ${sha256}`,
  reportCheckFailed: 'Warning: the case did NOT pass its check. The report lists the findings on its cover page.',
  reportPdfA: (target, validated) => `PDF/A-${target}${validated ? ' (checked)' : ' (not checked, no validator)'}`,
  reportNeedsChrome: (reason) => `The case report needs Google Chrome: ${reason}`,
  encryptKeepsReports: 'Note: case reports (case-report_….pdf) are not encrypted with the case. They stay in the plain folder. Please keep them safe yourself or delete them; they can be made again at any time after case open. The selectors (selectors.json) are encrypted along.',
};

/** Texts for the given language. */
export function collectionMessages(locale: Locale): CollectionMessages {
  return locale === 'de' ? de : en;
}
