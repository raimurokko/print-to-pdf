/**
 * What: A short readable summary of the time-stamps of one capture
 *   (timestamp-report.md): the "hash of the hash list" (SHA-256 of
 *   manifest.json) and, for every time-stamp file, the authority, the time
 *   it states and its qualification, plus how to check it without this tool.
 * Why: The technical report is written before the time-stamp and cannot
 *   name it; experts and courts still need the authority and the stamped
 *   value in plain words (Berkeley Protocol, Annex IV: "hash of hash list",
 *   named time service).
 * Security/quality: The file summarises, it proves nothing: it is written
 *   after the stamp and so not covered by it, and it says so. The folder
 *   check compares the stated hash with manifest.json, so an edited summary
 *   is reported as changed. Only tool-made values go in; the authority name
 *   comes from the user's own settings or the built-in list and is escaped.
 */
import type { Locale } from './messages.ts';

/** Fixed file name inside a capture folder (not listed in the manifest). */
export const TIMESTAMP_REPORT_NAME = 'timestamp-report.md';

/** One time-stamp file and what is known about it. */
export interface StampReportEntry {
  /** File name, e.g. "manifest.tsr" or "manifest.2.tsr". */
  readonly file: string;
  /** Name or address of the authority. */
  readonly authority: string;
  /** Time stated in the time-stamp (ISO 8601). */
  readonly genTime: string;
  /** Qualification level found, if checked. */
  readonly qualified?: string;
}

/**
 * What: Escapes a value for a Markdown table cell.
 * Why: The authority name comes from settings; it must not be able to add
 *   rows, links, HTML or a second hash that a reader or the folder check
 *   could take for the real one.
 * Security/quality: Backslash-escapes every Markdown and HTML character
 *   that could start markup and folds line breaks into one space.
 */
function cell(text: string): string {
  return text.replace(/[\\`*_[\]<>|#]/gu, (c) => `\\${c}`).replace(/\s+/gu, ' ').trim();
}

const T = {
  de: {
    title: 'Zeitstempel dieser Erfassung',
    note: 'Diese Datei fasst nur zusammen und ist selbst nicht vom Zeitstempel gedeckt (sie entsteht danach). Maßgeblich sind `manifest.json` und die `.tsr`-Dateien.',
    hash: 'Hash der Hashliste (SHA-256 von `manifest.json`)',
    file: 'Datei',
    authority: 'Zeitstempelstelle',
    time: 'Zeit laut Zeitstempel',
    qualified: 'Qualifiziert (eIDAS)',
    notChecked: 'nicht geprüft',
    check: 'Prüfen ohne print-to-pdf',
    checkText: 'Mit OpenSSL und dem Zertifikat der Zeitstempelstelle:',
  },
  en: {
    title: 'Time-stamps of this capture',
    note: 'This file only summarises and is itself not covered by the time-stamp (it is written afterwards). `manifest.json` and the `.tsr` files are what counts.',
    hash: 'Hash of the hash list (SHA-256 of `manifest.json`)',
    file: 'File',
    authority: 'Time-stamp authority',
    time: 'Time stated in the stamp',
    qualified: 'Qualified (eIDAS)',
    notChecked: 'not checked',
    check: 'Checking without print-to-pdf',
    checkText: "With OpenSSL and the authority's certificate:",
  },
} as const;

/**
 * What: Builds the summary text.
 * Why: See the module comment.
 * Security/quality: Rejects a malformed hash; escapes every cell.
 */
export function timestampReport(manifestSha256: string, entries: readonly StampReportEntry[], locale: Locale): string {
  if (!/^[0-9a-f]{64}$/u.test(manifestSha256)) throw new TypeError('manifestSha256 must be a SHA-256 value');
  const t = T[locale];
  // File names are fixed by this tool (manifest.tsr, manifest.N.tsr), so
  // they go into the code span unescaped; only they are allowed here.
  for (const e of entries) if (!/^manifest(\.\d{1,2})?\.tsr$/u.test(e.file)) throw new TypeError('Unknown time-stamp file');
  const rows = entries.map((e) => `| \`${e.file}\` | ${cell(e.authority)} | ${cell(e.genTime)} | ${cell(e.qualified ?? t.notChecked)} |`);
  return [
    `# ${t.title}`,
    '',
    t.note,
    '',
    `**${t.hash}:** \`${manifestSha256}\``,
    '',
    `| ${t.file} | ${t.authority} | ${t.time} | ${t.qualified} |`,
    '|---|---|---|---|',
    ...rows,
    '',
    `## ${t.check}`,
    '',
    t.checkText,
    '',
    '```',
    'shasum -a 256 manifest.json',
    'openssl ts -reply -in manifest.tsr -text',
    'openssl ts -verify -data manifest.json -in manifest.tsr -CAfile <ca.pem> -untrusted <tsa.pem>',
    '```',
    '',
  ].join('\n');
}

/**
 * What: Reads the stated hash back from a summary.
 * Why: The folder check compares it with manifest.json.
 * Security/quality: Returns undefined if no well-formed value is found.
 */
export function statedManifestHash(text: string): string | undefined {
  return /`([0-9a-f]{64})`/u.exec(text)?.[1];
}
