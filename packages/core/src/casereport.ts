/**
 * What: The case report as an HTML page, to be printed to PDF/A: cover page,
 *   list of captures (time, manifest hash, time-stamp and its
 *   qualification), selector hits, the case log, and a note on the
 *   procedure and how to check everything independently.
 * Why: Courts, lawyers and colleagues read one document, not a folder of
 *   JSON files. Every statement in it comes from the case log, the capture
 *   folders and the case check made right before; it adds no new claims and
 *   says so, and it says how each value can be checked without this tool.
 * Security/quality: Pure function, no file or network access. All text from
 *   pages and from the case (titles, addresses, notes, selector values) is
 *   HTML-escaped; hit markers are inserted only after escaping. The page
 *   carries a content security policy that forbids scripts and any loading,
 *   so even a mistake in escaping could not fetch or run anything.
 *   Bold and italic text use plain spans with a style, not <strong> or <em>:
 *   the browser tags those as "Strong" and "Em", which PDF 1.7 (the base of
 *   PDF/A-2) does not know, and level A would then fail.
 */
import { displaySelector, MARK_END, MARK_START, type SelectorKind } from './selectors.ts';
import { TLP_LABELS, type TlpLabel } from './marking.ts';
import type { Locale } from './messages.ts';
import { escapeHtml } from './template.ts';

/** One capture row of the report. */
export interface CaseReportCapture {
  readonly folder: string;
  readonly captureId?: string;
  /** Page title, may hold hit markers (see MARK_START). Untrusted. */
  readonly title: string;
  readonly url: string;
  readonly retrievedAt: string;
  readonly tlp: string;
  readonly manifestSha256: string;
  readonly timestampedAt?: string;
  /** Qualification level as in manifest.tsr.json. */
  readonly qualified?: string;
  /** Display values of the selectors this capture matches. */
  readonly selectors: readonly string[];
}

/** One selector with the numbers (1-based rows) of the captures it matches. */
export interface CaseReportSelector {
  readonly value: string;
  readonly kind: SelectorKind;
  readonly addedAt: string;
  readonly rows: readonly number[];
}

/** One event of the case log. */
export interface CaseReportEvent {
  readonly seq: number;
  readonly at: string;
  readonly action: string;
  /** Capture folder the event concerns (also for a continued chain of custody). */
  readonly folder?: string;
  /** For a receipt: number of the hand-over event it answers. */
  readonly answers?: number;
  /** For device registration and revocation: name and fingerprint. */
  readonly device?: string;
  /** For a revocation: why (lost, retired, compromised, other). */
  readonly reason?: string;
  /** For a device registration: whose device it is, if stated. */
  readonly owner?: string;
  /** Device whose signature on this line the check verified (name and fingerprint). */
  readonly signedBy?: string;
  /** Device the line names, when its signature is missing or does not count. */
  readonly namesDevice?: string;
  readonly actor?: string;
  /** Role the actor named for this step (see PERFORMER_ROLES in custody.ts). */
  readonly performerRole?: string;
  /** Recipient of a hand-over, as the log names it (role changes name the actor instead). */
  readonly target?: string;
  /** Place of a hand-over or receipt, only if someone entered it. */
  readonly location?: string;
  readonly note?: string;
  readonly members: number;
  readonly stamped: boolean;
}

/** Everything the report shows. */
export interface CaseReportInput {
  readonly locale: Locale;
  readonly createdAt: string;
  readonly tool: string;
  readonly caseId: string;
  readonly caseTitle?: string;
  readonly caseCreatedAt: string;
  readonly check: {
    readonly ok: boolean;
    readonly members: number;
    readonly events: number;
    readonly root?: string;
    readonly stampsValid: number;
    readonly stampsInvalid: number;
    readonly problems: readonly string[];
  };
  readonly captures: readonly CaseReportCapture[];
  readonly selectors: readonly CaseReportSelector[];
  readonly events: readonly CaseReportEvent[];
  /** Captures that could not be read, with the reason code. */
  readonly skipped: ReadonlyArray<{ readonly id: string; readonly reason: string }>;
}

/** Strictest TLP label among the captures (the report carries it). */
export function strictestTlp(labels: readonly string[]): TlpLabel {
  let best = 0;
  for (const l of labels) best = Math.max(best, TLP_LABELS.indexOf(l as TlpLabel));
  return TLP_LABELS[best] as TlpLabel;
}

const T = {
  de: {
    lang: 'de',
    doc: 'Fallbericht',
    cover: 'Deckblatt',
    caseTitle: 'Akte',
    noTitle: '(ohne Titel)',
    caseId: 'Kennung der Akte',
    caseCreated: 'Akte angelegt',
    created: 'Bericht erstellt',
    tool: 'Werkzeug',
    marking: 'Kennzeichnung (strengste der Belege)',
    members: 'Belege in der Akte',
    events: 'Ereignisse im Protokoll',
    root: 'Merkle-Wurzel (nach dem letzten Ereignis)',
    check: 'Prüfung der Akte unmittelbar vor dem Bericht',
    checkOk: 'bestanden: Akte vollständig und unverändert',
    checkBad: 'NICHT bestanden',
    stamps: (v: number, i: number) => `${v} gültige Zeitstempel im Protokoll${i > 0 ? `, ${i} ungültig` : ''}`,
    derived: 'Dieser Bericht ist eine Zusammenfassung. Er ist selbst kein Beleg. Maßgeblich sind die Beleg-Ordner und das Akten-Protokoll; jede Angabe hier lässt sich dort nachprüfen (siehe Anhang).',
    list: 'Belegliste',
    nr: 'Nr.',
    page: 'Seite (Titel, Adresse)',
    time: 'Erfasst',
    hash: 'SHA-256 von manifest.json',
    stamp: 'Zeitstempel',
    qual: 'Qualifikation',
    noStamp: 'keiner',
    hits: 'Selektoren',
    q: {
      'verified-by-trusted-list': 'qualifiziert (EU-Vertrauensliste geprüft)',
      'stated-by-authority': 'laut Zeitstempelstelle qualifiziert (nicht mit Vertrauensliste geprüft)',
      'stated-by-user': 'nur laut Angabe der erfassenden Person',
      no: 'nicht qualifiziert',
    } as Record<string, string>,
    unknownQ: 'nicht geprüft',
    selectors: 'Selektor-Treffer',
    noSelectors: 'Für diese Akte sind keine Selektoren festgelegt.',
    sel: 'Selektor',
    kind: 'Art',
    since: 'festgelegt',
    rows: 'Treffer (Nr. in der Belegliste)',
    none: 'keine',
    kinds: { term: 'Begriff', cve: 'CVE', cwe: 'CWE', attack: 'ATT&CK', hash: 'Hash', ip: 'IP-Adresse', domain: 'Domain' } as Record<SelectorKind, string>,
    selNote: 'Treffer sind automatische Textfunde in Titel, Adresse, Artikeltext, Kennungen und Seitenangaben (Groß- und Kleinschreibung sowie Akzente werden nicht unterschieden; Wörter in dieser Reihenfolge). Ein Treffer ist ein Hinweis, keine Feststellung. Kein Treffer heißt nicht, dass der Inhalt fehlt: Text in Bildern oder eingebetteten Dateien wird nicht durchsucht.',
    log: 'Akten-Protokoll',
    seq: 'Nr.',
    at: 'Zeit',
    action: 'Ereignis',
    detail: 'Beleg / Notiz',
    count: 'Belege danach',
    stamped: 'Zeitstempel',
    yes: 'ja',
    no: 'nein',
    actions: {
      opened: 'angelegt', added: 'aufgenommen', removed: 'ausgetragen', note: 'Notiz', custody: 'Verwahrkette fortgesetzt',
      'handed-over': 'übergeben', received: 'empfangen', exported: 'exportiert', 'opened-read': 'geöffnet', rekeyed: 'neu verschlüsselt',
      'shares-created': 'Schlüsselteile erstellt', 'shares-combined': 'Schlüsselteile zusammengesetzt', 'role-assigned': 'Rolle zugewiesen', 'role-revoked': 'Rolle entzogen', 'device-added': 'Gerät eingetragen', 'device-revoked': 'Gerät gesperrt',
    } as Record<string, string>,
    to: 'an',
    device: 'Gerät',
    owner: 'gehört',
    signedBy: 'signiert von Gerät',
    namesDevice: 'gibt Gerät an, Signatur nicht bestätigt:',
    reasons: { lost: 'verloren', retired: 'außer Dienst', compromised: 'kompromittiert', other: 'anderer Grund' },
    answers: 'Antwort auf Übergabe',
    place: 'Ort',
    role: 'Rolle',
    roles: { investigator: 'erfasst', examiner: 'prüft oder wertet aus', custodian: 'verwahrt', recipient: 'empfängt' } as Record<string, string>,
    skipped: 'Nicht lesbare Belege',
    skipReasons: { 'no-manifest': 'kein Manifest', changed: 'Datei geändert', unreadable: 'nicht lesbar', 'not-in-case': 'nicht im Protokoll', missing: 'fehlt' } as Record<string, string>,
    problems: 'Befunde der Prüfung',
    annex: 'Anhang: Hinweise zum Verfahren',
    annexText: [
      'Was der Bericht zeigt: die Belege, die das Akten-Protokoll zum Zeitpunkt des Berichts als Mitglieder führt, mit den Werten aus ihren Beleg-Ordnern. Unmittelbar vor dem Bericht wurde die ganze Akte geprüft (Protokoll, Zeitstempel, jeder Beleg-Ordner); das Ergebnis steht auf dem Deckblatt.',
      'Erfassungszeit: Uhr des Rechners, beim Erfassen mit einem Zeitserver abgeglichen (siehe Beleg-JSON, retrieval.clock). Zeitstempel: Zeit, die eine Zeitstempelstelle nach RFC 3161 über die Prüfsumme von manifest.json bestätigt hat. Die Zeitstempelstelle hat nur die Prüfsumme gesehen, nie den Inhalt.',
      'Qualifikation: „qualifiziert (EU-Vertrauensliste geprüft)“ heißt, die Stelle stand zur Zeit des Stempels als qualifiziert in der EU-Vertrauensliste (eIDAS). Die übrigen Stufen sagen, worauf sich die Angabe stützt.',
      'Prüfsumme: SHA-256 der Datei manifest.json im Beleg-Ordner, nachrechenbar mit „shasum -a 256 manifest.json“ (macOS) oder „sha256sum manifest.json“ (Linux). Das Manifest listet wiederum die Prüfsummen aller Dateien des Belegs.',
      'Zeitstempel prüfen ohne dieses Werkzeug: „openssl ts -verify -data manifest.json -in manifest.tsr -CAfile <Zertifikate der Stelle>“.',
      'Vollständigkeit: Jedes Ereignis im Protokoll nennt die Merkle-Wurzel aller Belege (Merkle-Baum nach RFC 6962, wie Certificate Transparency). „print-to-pdf case check <Akte>“ prüft die Akte; „case prove“ und „case verify-proof“ belegen für einen einzelnen Beleg, dass er zur Akte gehörte, ohne die anderen zu zeigen.',
      'Grenzen: Das Werkzeug zeigt, was ein Server zu einer Zeit ausgeliefert hat. Es sagt nichts darüber, ob der Inhalt wahr ist oder wer ihn verfasst hat. Die vollständige Verfahrensbeschreibung liegt dem Werkzeug bei (docs/verfahren.md, englisch docs/method.md).',
    ],
    pageOf: 'Seite',
    of: 'von',
  },
  en: {
    lang: 'en',
    doc: 'Case report',
    cover: 'Cover page',
    caseTitle: 'Case',
    noTitle: '(no title)',
    caseId: 'Case identifier',
    caseCreated: 'Case opened',
    created: 'Report made',
    tool: 'Tool',
    marking: 'Marking (strictest of the captures)',
    members: 'Captures in the case',
    events: 'Events in the log',
    root: 'Merkle root (after the last event)',
    check: 'Check of the case right before the report',
    checkOk: 'passed: case complete and unchanged',
    checkBad: 'NOT passed',
    stamps: (v: number, i: number) => `${v} valid time-stamps in the log${i > 0 ? `, ${i} not valid` : ''}`,
    derived: 'This report is a summary. It is not evidence itself. The capture folders and the case log are what counts; every value here can be checked there (see the annex).',
    list: 'List of captures',
    nr: 'No.',
    page: 'Page (title, address)',
    time: 'Captured',
    hash: 'SHA-256 of manifest.json',
    stamp: 'Time-stamp',
    qual: 'Qualification',
    noStamp: 'none',
    hits: 'Selectors',
    q: {
      'verified-by-trusted-list': 'qualified (checked with the EU trusted list)',
      'stated-by-authority': 'qualified according to the authority (not checked with the trusted list)',
      'stated-by-user': 'only according to the person who captured',
      no: 'not qualified',
    } as Record<string, string>,
    unknownQ: 'not checked',
    selectors: 'Selector hits',
    noSelectors: 'No selectors are set for this case.',
    sel: 'Selector',
    kind: 'Kind',
    since: 'set',
    rows: 'Hits (No. in the list of captures)',
    none: 'none',
    kinds: { term: 'term', cve: 'CVE', cwe: 'CWE', attack: 'ATT&CK', hash: 'hash', ip: 'IP address', domain: 'domain' } as Record<SelectorKind, string>,
    selNote: 'Hits are automatic text matches in title, address, article text, identifiers and page facts (upper and lower case and accents are treated the same; words in this order). A hit is a pointer, not a finding. No hit does not mean the content is absent: text in images or embedded files is not searched.',
    log: 'Case log',
    seq: 'No.',
    at: 'Time',
    action: 'Event',
    detail: 'Capture / note',
    count: 'Captures after',
    stamped: 'Time-stamp',
    yes: 'yes',
    no: 'no',
    actions: {
      opened: 'opened', added: 'added', removed: 'removed', note: 'note', custody: 'chain of custody continued',
      'handed-over': 'handed over', received: 'received', exported: 'exported', 'opened-read': 'opened to read', rekeyed: 're-encrypted',
      'shares-created': 'key shares made', 'shares-combined': 'key shares combined', 'role-assigned': 'role assigned', 'role-revoked': 'role taken away', 'device-added': 'device registered', 'device-revoked': 'device revoked',
    } as Record<string, string>,
    to: 'to',
    device: 'device',
    owner: 'belongs to',
    signedBy: 'signed by device',
    namesDevice: 'names device, signature not confirmed:',
    reasons: { lost: 'lost', retired: 'retired', compromised: 'compromised', other: 'other reason' },
    answers: 'answers hand-over',
    place: 'place',
    role: 'role',
    roles: { investigator: 'collects', examiner: 'checks or analyses', custodian: 'keeps', recipient: 'receives' } as Record<string, string>,
    skipped: 'Captures that could not be read',
    skipReasons: { 'no-manifest': 'no manifest', changed: 'file changed', unreadable: 'not readable', 'not-in-case': 'not in the log', missing: 'missing' } as Record<string, string>,
    problems: 'Findings of the check',
    annex: 'Annex: notes on the procedure',
    annexText: [
      'What the report shows: the captures that the case log lists as members at the time of the report, with the values from their capture folders. Right before the report, the whole case was checked (log, time-stamps, every capture folder); the result is on the cover page.',
      'Capture time: the computer clock, compared with a time server at capture (see the evidence JSON, retrieval.clock). Time-stamp: the time an RFC 3161 time-stamp authority confirmed over the checksum of manifest.json. The authority only saw the checksum, never the content.',
      'Qualification: "qualified (checked with the EU trusted list)" means the authority was listed as qualified in the EU trusted list (eIDAS) at the time of the stamp. The other levels say what the statement rests on.',
      'Checksum: SHA-256 of the file manifest.json in the capture folder; recompute it with "shasum -a 256 manifest.json" (macOS) or "sha256sum manifest.json" (Linux). The manifest in turn lists the checksums of all files of the capture.',
      'Check a time-stamp without this tool: "openssl ts -verify -data manifest.json -in manifest.tsr -CAfile <certificates of the authority>".',
      'Completeness: each event in the log names the Merkle root of all captures (Merkle tree as in RFC 6962, like Certificate Transparency). "print-to-pdf case check <case>" checks the case; "case prove" and "case verify-proof" show for a single capture that it belonged to the case, without showing the others.',
      'Limits: the tool shows what a server delivered at a given time. It says nothing about whether the content is true or who wrote it. The full description of the procedure comes with the tool (docs/method.md, in German docs/verfahren.md).',
    ],
    pageOf: 'Page',
    of: 'of',
  },
} as const;

/** Escapes text and turns hit markers into <mark> elements. */
function marked(text: string): string {
  return escapeHtml(text.replace(/\s+/gu, ' ').trim()).replaceAll(MARK_START, '<mark>').replaceAll(MARK_END, '</mark>');
}

/** Escapes text and drops any hit markers. */
function h(text: string): string {
  return escapeHtml(text.replace(/[\uE000\uE001]/gu, ''));
}

/**
 * What: Shows an ISO 8601 time as date and time on two lines.
 * Why: Narrow table columns; the full value stays readable and exact.
 * Security/quality: Escaped like all other text.
 */
function timeCell(iso: string): string {
  const at = iso.indexOf('T');
  return at < 0 ? h(iso) : `${h(iso.slice(0, at))}<br>${h(iso.slice(at + 1))}`;
}

/**
 * What: Breaks a long hash into groups so it wraps in a table cell.
 * Why: A 64-character hash would overflow the column.
 * Security/quality: Hex input only; anything else is escaped as text.
 */
function hashCell(hex: string): string {
  return /^[0-9a-f]{64}$/u.test(hex) ? `<code class="hash">${(hex.match(/.{16}/gu) ?? [hex]).join('<br>')}</code>` : h(hex);
}

/**
 * What: Builds the whole report page.
 * Why: One HTML document, printed to PDF by the browser (tagged, so
 *   screen readers and archive checks see headings and tables).
 * Security/quality: See module comment.
 */
export function caseReportHtml(input: CaseReportInput): string {
  const t = T[input.locale];
  const tlp = strictestTlp(input.captures.map((c) => c.tlp));
  const row = (cells: readonly string[]): string => `<tr>${cells.map((c) => `<td>${c}</td>`).join('')}</tr>`;
  const head = (cells: readonly string[]): string => `<thead><tr>${cells.map((c) => `<th scope="col">${c}</th>`).join('')}</tr></thead>`;
  const cover = [
    ['caseTitle', input.caseTitle === undefined ? h(t.noTitle) : h(input.caseTitle)],
    ['caseId', `<code>${h(input.caseId)}</code>`],
    ['caseCreated', h(input.caseCreatedAt)],
    ['created', h(input.createdAt)],
    ['tool', h(input.tool)],
    ['marking', `<span class="b">${h(tlp)}</span>`],
    ['members', String(input.check.members)],
    ['events', String(input.check.events)],
    ['root', input.check.root === undefined ? '–' : `<code>${h(input.check.root)}</code>`],
    ['check', `<span class="b">${input.check.ok ? h(t.checkOk) : h(t.checkBad)}</span><br>${h(t.stamps(input.check.stampsValid, input.check.stampsInvalid))}`],
  ] as const;
  const captures = input.captures.map((c, i) =>
    row([
      String(i + 1),
      `<span class="title">${marked(c.title === '' ? c.folder : c.title)}</span><br><span class="url">${h(c.url)}</span><br><span class="small">${h(c.folder)}</span>`,
      timeCell(c.retrievedAt),
      hashCell(c.manifestSha256),
      c.timestampedAt === undefined ? h(t.noStamp) : timeCell(c.timestampedAt),
      c.timestampedAt === undefined ? '–' : h(c.qualified === undefined ? t.unknownQ : (t.q[c.qualified] ?? c.qualified)),
      c.selectors.length === 0 ? '–' : c.selectors.map(h).join('<br>'),
    ]),
  );
  const selectors = input.selectors.map((s) =>
    row([`<code>${h(displaySelector(s))}</code>`, h(t.kinds[s.kind]), h(s.addedAt), s.rows.length === 0 ? h(t.none) : s.rows.join(', ')]),
  );
  // Who acted and in which role, e.g. "(Kim; role: examiner – checks or
  // analyses)". The role code stays visible next to the plain words, so
  // the report matches the log and the exchange formats exactly.
  const who = (e: CaseReportEvent): string => {
    const role = e.performerRole === undefined ? '' : `${t.role}: ${e.performerRole}${t.roles[e.performerRole] === undefined ? '' : ` – ${t.roles[e.performerRole]}`}`;
    const parts = [e.actor ?? '', role].filter((x) => x !== '').map(h);
    return parts.length === 0 ? '' : `(${parts.join('; ')})`;
  };
  // What: one table row per case-log event, with recipient and place for
  // hand-overs. Why: a report reader must see who received the case and
  // where, without opening the log. Security/quality: every value is
  // escaped; the place appears only because someone entered it on purpose.
  const events = input.events.map((e) =>
    row([
      String(e.seq),
      h(e.at),
      h(t.actions[e.action] ?? e.action),
      [e.folder === undefined ? '' : h(e.folder), e.answers === undefined ? '' : h(`${t.answers} #${e.answers}`), e.device === undefined ? '' : h(`${t.device}: ${e.device}`), e.reason === undefined ? '' : h(`(${(t.reasons as Record<string, string>)[e.reason] ?? e.reason})`), e.owner === undefined ? '' : h(`${t.owner}: ${e.owner}`), who(e), e.signedBy === undefined ? '' : h(`(${t.signedBy} ${e.signedBy})`), e.namesDevice === undefined ? '' : h(`(${t.namesDevice} ${e.namesDevice})`), e.target === undefined ? '' : h(`${t.to}: ${e.target}`), e.location === undefined ? '' : h(`${t.place}: ${e.location}`), e.note === undefined ? '' : `<span class="i">${h(e.note)}</span>`].filter((x) => x !== '').join(' '),
      String(e.members),
      e.stamped ? h(t.yes) : h(t.no),
    ]),
  );
  return [
    '<!DOCTYPE html>',
    `<html lang="${t.lang}"><head><meta charset="utf-8">`,
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
    `<title>${h(t.doc)} – ${h(input.caseTitle ?? input.caseId)}</title>`,
    '<style>',
    '@page { size: A4; margin: 18mm 14mm 18mm 14mm; }',
    'body { font-family: "Helvetica Neue", Arial, "Liberation Sans", sans-serif; font-size: 9.5pt; line-height: 1.35; color: #000; }',
    'h1 { font-size: 20pt; margin: 0 0 6mm; } h2 { font-size: 13pt; margin: 8mm 0 3mm; break-after: avoid; }',
    'table { width: 100%; border-collapse: collapse; } th, td { border: 0.4pt solid #444; padding: 1.2mm 1.5mm; vertical-align: top; text-align: left; }',
    'tr { break-inside: avoid; } thead { display: table-header-group; } th { font-weight: bold; }',
    'code { font-family: Menlo, Consolas, "DejaVu Sans Mono", monospace; font-size: 8pt; overflow-wrap: anywhere; }',
    '.url, .small { font-size: 8pt; overflow-wrap: anywhere; } .small { color: #333; }',
    'mark { background: none; color: inherit; font-weight: bold; text-decoration: underline; } .b { font-weight: bold; } .i { font-style: italic; }',
    // Column widths of the capture list: title and address get the most room.
    '.list col.n { width: 5%; } .list col.p { width: 27%; } .list col.t { width: 13%; } .list col.h { width: 18%; } .list col.s { width: 13%; } .list col.q { width: 12%; } .list col.x { width: 12%; }',
    // Hashes never get hyphens or other breaks inside a group: a dash in a
    // printed hash would make it look like a different value.
    '.list { table-layout: fixed; font-size: 8pt; } .list th, .list td { overflow-wrap: anywhere; } .list .title, .list th { hyphens: auto; }',
    '.hash { font-size: 7pt; white-space: nowrap; hyphens: none; }',
    '.cover th { width: 34%; } .note { margin: 3mm 0; } section.break { break-before: page; }',
    '</style></head><body>',
    `<header><h1>${h(t.doc)}</h1></header>`,
    `<section aria-label="${h(t.cover)}"><table class="cover"><tbody>`,
    ...cover.map(([k, v]) => `<tr><th scope="row">${h(t[k])}</th><td>${v}</td></tr>`),
    '</tbody></table>',
    `<p class="note">${h(t.derived)}</p>`,
    ...(input.check.problems.length === 0 ? [] : [`<h2>${h(t.problems)}</h2><ul>`, ...input.check.problems.map((p) => `<li>${h(p)}</li>`), '</ul>']),
    '</section>',
    `<section class="break"><h2>${h(t.list)}</h2><table class="list"><colgroup><col class="n"><col class="p"><col class="t"><col class="h"><col class="s"><col class="q"><col class="x"></colgroup>`,
    head([t.nr, t.page, t.time, t.hash, t.stamp, t.qual, t.hits].map(h)),
    `<tbody>${captures.join('')}</tbody></table>`,
    ...(input.skipped.length === 0 ? [] : [`<h2>${h(t.skipped)}</h2><ul>`, ...input.skipped.map((s) => `<li>${h(s.id)}: ${h(t.skipReasons[s.reason] ?? s.reason)}</li>`), '</ul>']),
    '</section>',
    `<section><h2>${h(t.selectors)}</h2>`,
    input.selectors.length === 0 ? `<p>${h(t.noSelectors)}</p>` : `<table>${head([t.sel, t.kind, t.since, t.rows].map(h))}<tbody>${selectors.join('')}</tbody></table><p class="note">${h(t.selNote)}</p>`,
    '</section>',
    `<section><h2>${h(t.log)}</h2><table>`,
    head([t.seq, t.at, t.action, t.detail, t.count, t.stamped].map(h)),
    `<tbody>${events.join('')}</tbody></table></section>`,
    `<section class="break"><h2>${h(t.annex)}</h2>`,
    ...t.annexText.map((p) => `<p>${h(p)}</p>`),
    '</section>',
    '</body></html>',
  ].join('\n');
}

/**
 * What: Header and footer of every page (browser print templates).
 * Why: Each page names the case, the marking and its page number, so a
 *   single printed sheet can be placed.
 * Security/quality: All values escaped; the browser fills in the page
 *   numbers through its own class names.
 */
export function caseReportFrame(input: Pick<CaseReportInput, 'locale' | 'caseId' | 'caseTitle' | 'createdAt' | 'captures'>): { header: string; footer: string } {
  const t = T[input.locale];
  const style = 'font-family:Helvetica,Arial,sans-serif;font-size:7.5pt;width:100%;padding:0 14mm;display:flex;justify-content:space-between;gap:4mm;';
  const tlp = strictestTlp(input.captures.map((c) => c.tlp));
  return {
    header: `<div style="${style}"><span>${h(t.doc)} – ${h(input.caseTitle ?? input.caseId)}</span><span style="font-weight:bold;">${h(tlp)}</span></div>`,
    footer: `<div style="${style}"><span>${h(input.caseId)} · ${h(input.createdAt)}</span><span>${h(t.pageOf)} <span class="pageNumber"></span> ${h(t.of)} <span class="totalPages"></span></span></div>`,
  };
}
