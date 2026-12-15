/**
 * What: A readable technical report for one capture (capture-report.md),
 *   laid out like the "online data collection form" in Annex IV of the
 *   Berkeley Protocol: collection, target, package, services, plus the
 *   changes capturing made and every step with its time.
 * Why: Experts, lawyers and courts read a report, not JSON. Everything in
 *   it comes from the record and the capture log, so it adds no new claims;
 *   it is listed in the manifest and so covered by the time-stamp.
 * Security/quality: Built from tool-made data only; page-supplied text
 *   (title, addresses) is escaped for Markdown. It never contains the
 *   collector's IP address, user or computer name: those exist only in the
 *   optional private record, of which the manifest holds a salted hash.
 */
import type { BundleFile } from './bundle.ts';
import type { CaptureLog } from './capturelog.ts';
import type { EvidenceRecord } from './evidence.ts';
import type { Locale } from './messages.ts';

/** Fixed file name inside a capture folder. */
export const CAPTURE_REPORT_NAME = 'capture-report.md';

/** Escapes text from a web page for a Markdown table cell or line. */
function md(text: string): string {
  return text.replace(/[\\`*_[\]<>|#]/gu, (c) => `\\${c}`).replace(/\s+/gu, ' ').trim();
}

const T = {
  de: {
    title: 'Technischer Bericht zur Erfassung',
    intro: 'Aufbau nach dem Erhebungsformular in Annex IV des Berkeley Protocol on Digital Open Source Investigations. Alle Angaben stammen aus dem Beleg-JSON und dem Erfassungsprotokoll dieses Ordners.',
    collection: 'Erfassung',
    target: 'Ziel',
    tdm: 'Vorbehalt Text und Data Mining',
    tdmText: { reserved: 'vorbehalten', 'not-reserved': 'nicht vorbehalten', 'none-found': 'kein maschinenlesbarer Vorbehalt gefunden (heißt nicht: erlaubt)', unknown: 'nicht geprüft' },
    pkg: 'Paket',
    services: 'Dienste',
    effects: 'Veränderungen durch die Erfassung',
    steps: 'Schritte',
    id: 'Beleg (Ordner)',
    captureId: 'Beleg-ID',
    topics: 'Themen und Schlagworte',
    collector: 'Erfassende Person (Pseudonym)',
    persona: 'Virtuelle Identität',
    collectorIp: 'IP-Adresse der erfassenden Person',
    ipPrivate: 'nicht im Beleg; versiegelt in der internen Aufzeichnung (Hash in manifest.json unter privateRecord)',
    ipNone: 'nicht erfasst (Schutz der erfassenden Person)',
    start: 'Beginn',
    end: 'Ende',
    timeService: 'Zeitdienst',
    url: 'Adresse (angefragt)',
    finalUrl: 'Adresse (geladen)',
    pageTitle: 'Titel der Seite',
    targetIps: 'Server-IP(s)',
    viaProxy: 'nicht bekannt: über Proxy geladen (der Server sah den Proxy, nicht die erfassende Person)',
    html: 'HTML-Quelle',
    screenshot: 'Bildschirmfoto',
    data: 'Erfasste Daten',
    file: 'Datei',
    origin: 'Herkunft',
    method: 'Verfahren',
    hashList: 'Hashliste',
    hashListText: '`manifest.json` enthält die SHA-256-Prüfsummen aller Dateien dieses Ordners (auch dieses Berichts).',
    hashOfList: 'Hash der Hashliste',
    hashOfListText: 'SHA-256 von `manifest.json`; durch den Zeitstempel `manifest.tsr` (RFC 3161) bestätigt. Er entsteht nach diesem Bericht; wurde gestempelt, stehen Wert und Zeitstempelstellen in `timestamp-report.md`.',
    software: 'Software',
    ipService: 'IP-Dienst',
    ipServiceText: 'keiner; die Server-IP stammt aus der Verbindung des Browsers',
    whois: 'WHOIS/RDAP-Dienst',
    whoisText: 'nicht abgefragt',
    yes: 'ja',
    no: 'nein',
    none: '–',
    notGiven: 'nicht angegeben',
    original: 'Original',
    derived: 'abgeleitet',
  },
  en: {
    title: 'Technical capture report',
    intro: 'Laid out like the online data collection form in Annex IV of the Berkeley Protocol on Digital Open Source Investigations. All statements come from the record (JSON) and the capture log in this folder.',
    collection: 'Collection',
    target: 'Target',
    tdm: 'Text and data mining reservation',
    tdmText: { reserved: 'reserved', 'not-reserved': 'not reserved', 'none-found': 'no machine-readable reservation found (does not mean: allowed)', unknown: 'not checked' },
    pkg: 'Package',
    services: 'Services',
    effects: 'Changes made by capturing',
    steps: 'Steps',
    id: 'Capture (folder)',
    captureId: 'Capture ID',
    topics: 'Topics and tags',
    collector: 'Collector (pseudonym)',
    persona: 'Virtual identity',
    collectorIp: "Collector's IP address",
    ipPrivate: 'not in the capture; sealed in the private record (hash in manifest.json under privateRecord)',
    ipNone: 'not recorded (protection of the collector)',
    start: 'Start',
    end: 'End',
    timeService: 'Time service',
    url: 'Address (requested)',
    finalUrl: 'Address (loaded)',
    pageTitle: 'Page title',
    targetIps: 'Server IP(s)',
    viaProxy: 'not known: loaded through a proxy (the server saw the proxy, not the person capturing)',
    html: 'HTML source',
    screenshot: 'Screenshot',
    data: 'Captured data',
    file: 'File',
    origin: 'Origin',
    method: 'Method',
    hashList: 'Hash list',
    hashListText: '`manifest.json` holds the SHA-256 checksums of all files in this folder (this report included).',
    hashOfList: 'Hash of the hash list',
    hashOfListText: 'SHA-256 of `manifest.json`, confirmed by the time-stamp `manifest.tsr` (RFC 3161). It is made after this report; if a stamp was made, the value and the authorities are in `timestamp-report.md`.',
    software: 'Software',
    ipService: 'IP service',
    ipServiceText: "none; the server IP comes from the browser's connection",
    whois: 'WHOIS/RDAP service',
    whoisText: 'not queried',
    yes: 'yes',
    no: 'no',
    none: '–',
    notGiven: 'not given',
    original: 'original',
    derived: 'derived',
  },
} as const;

/**
 * What: Writes the report as Markdown.
 * Why: See the module comment.
 * Security/quality: Pure; the files list must be the files already in the
 *   folder (the report adds itself to the manifest afterwards).
 */
export function captureReport(record: EvidenceRecord, log: CaptureLog | undefined, files: readonly BundleFile[], locale: Locale, privateRecord: boolean): string {
  const t = T[locale] ?? T.en;
  const clock = record.retrieval.clock;
  const clockText = clock.method === 'system' ? `${clock.method}` : `${clock.method.toUpperCase()} ${clock.server ?? ''}`.trim();
  const ips = [...new Set((record.network?.hops ?? []).map((h) => h.remoteAddress).filter((x): x is string => x !== undefined))];
  const roles = new Set(files.map((f) => f.role));
  const recordFile = new Map(record.files.map((f) => [f.fileName, f]));
  const topics = [...(record.topics ?? []).map((x) => `${x.scheme}:${x.code}`), ...(record.tags ?? [])];
  const lines = [
    `# ${t.title}`,
    '',
    t.intro,
    '',
    `## 1. ${t.collection}`,
    '',
    `| | |`,
    `|---|---|`,
    `| ${t.id} | \`${record.id}\` |`,
    `| ${t.captureId} | \`${record.captureId}\` |`,
    `| ${t.topics} | ${topics.length === 0 ? t.none : md(topics.join(', '))} |`,
    `| ${t.collector} | ${record.collector?.pseudonym === undefined ? t.notGiven : md(record.collector.pseudonym)} |`,
    `| ${t.persona} | ${record.collector?.persona === undefined ? t.notGiven : md(record.collector.persona)} |`,
    `| ${t.collectorIp} | ${privateRecord ? t.ipPrivate : t.ipNone} |`,
    `| ${t.start} | ${log?.collection?.startedAt ?? record.retrieval.retrievedAt} |`,
    `| ${t.end} | ${log?.collection?.endedAt ?? t.none} |`,
    `| ${t.timeService} | ${md(clockText)} |`,
    '',
    `## 2. ${t.target}`,
    '',
    `| | |`,
    `|---|---|`,
    `| ${t.url} | ${md(record.url)} |`,
    `| ${t.finalUrl} | ${md(record.finalUrl)} |`,
    `| ${t.pageTitle} | ${md(record.title) || t.none} |`,
    `| ${t.targetIps} | ${record.network?.via !== undefined ? t.viaProxy : ips.length === 0 ? t.none : ips.join(', ')} |`,
    ...(record.tdm === undefined ? [] : [`| ${t.tdm} | ${t.tdmText[record.tdm.status]}${record.tdm.findings.length === 0 ? '' : ` (${[...new Set(record.tdm.findings.map((f) => f.source))].join(', ')})`}, ${record.tdm.checkedAt} |`]),
    `| ${t.html} | ${roles.has('wacz') || roles.has('mhtml') ? `${t.yes} (${[roles.has('wacz') ? 'WACZ' : '', roles.has('mhtml') ? 'MHTML' : ''].filter((x) => x !== '').join(', ')})` : t.no} |`,
    `| ${t.screenshot} | ${roles.has('screenshot') ? t.yes : t.no} |`,
    '',
    `### ${t.data}`,
    '',
    `| ${t.file} | ${t.origin} | ${t.method} | SHA-256 |`,
    '|---|---|---|---|',
    ...files.map((f) => {
      const known = recordFile.get(f.path);
      const origin = known?.origin ?? (f.role === 'wacz' ? 'original' : 'derived');
      const method = known?.method ?? (f.role === 'evidence-pdfa3' ? 'PDF/A-3 copy with the record and the text version embedded' : f.role === 'evidence-json' ? 'Record written by the tool' : f.role === 'capture-log' ? 'Log written by the tool' : '');
      return `| \`${f.path}\` | ${origin === 'original' ? t.original : t.derived} | ${md(method)} | \`${f.sha256}\` |`;
    }),
    '',
    `## 3. ${t.pkg}`,
    '',
    `- **${t.hashList}:** ${t.hashListText}`,
    `- **${t.hashOfList}:** ${t.hashOfListText}`,
    '',
    `## 4. ${t.services}`,
    '',
    `| | |`,
    `|---|---|`,
    `| ${t.software} | ${record.tool.name} ${record.tool.version} (${record.tool.source})${log?.environment.browser === undefined ? '' : `, ${md(log.environment.browser)}`}${log === undefined ? '' : `, ${md(`${log.environment.os} ${log.environment.arch}`)}`} |`,
    `| ${t.timeService} | ${md(clockText)} |`,
    `| ${t.ipService} | ${t.ipServiceText} |`,
    `| ${t.whois} | ${t.whoisText} |`,
    '',
    `## 5. ${t.effects}`,
    '',
    ...(record.captureEffects ?? []).map((e) => `- \`${e.effect}\`${e.detail === undefined ? '' : `: ${md(e.detail)}`}`),
    '',
    `## 6. ${t.steps}`,
    '',
    '| # | Step | Start | ms | Result |',
    '|---|---|---|---|---|',
    ...(log?.steps ?? []).map((s, i) => `| ${i + 1} | ${s.step} | ${s.startedAt} | ${s.durationMs} | ${s.result}${s.detail === undefined ? '' : ` – ${md(s.detail)}`} |`),
    '',
  ];
  return lines.join('\n');
}
