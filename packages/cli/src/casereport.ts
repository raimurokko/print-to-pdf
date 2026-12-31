/**
 * What: Writes the case report of a plain case as a PDF/A-2 file: checks
 *   the case, reads every capture, finds selector hits, builds the report
 *   page (core/casereport.ts) and prints it with the installed browser.
 * Why: One readable document per case for courts, lawyers and colleagues,
 *   archived in the same format as the captures.
 * Security/quality:
 *   - Encrypted cases are refused; the report is made from the plain copy
 *     after "case open".
 *   - The case check runs first and its result is printed on the cover, so
 *     a report never hides a damaged or incomplete case.
 *   - The page is printed in a fresh, empty browser context with every
 *     request blocked; it holds no scripts and forbids loading anything
 *     (content security policy), so printing cannot reach the network.
 *   - With a proxy the browser is started with the same proxy settings as
 *     for a capture (proxy only, no own name lookups, no WebRTC, no QUIC),
 *     so even its own background traffic never leaves on the direct path.
 *   - The PDF claims only the PDF/A level a validator confirmed; without a
 *     validator it is written as 2u and marked "not validated", like the
 *     captures.
 *   - The file is created new (never overwrites) with mode 0600, because it
 *     lists titles, addresses and selectors of the case. By default it goes
 *     into the case folder, so no copy is left elsewhere.
 */
import { createHash } from 'node:crypto';
import { stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  caseReportFrame,
  caseReportHtml,
  CASE_STAMP_FOLDER,
  displaySelector,
  formatIsoWithOffset,
  formatPdfDate,
  localOffsetMinutes,
  TOOL_NAME,
  TOOL_VERSION,
  toPdfA,
  type CaseReportInput,
  type Locale,
  type PdfAStatus,
  type PdfDocumentInfo,
} from '@print-to-pdf/core';
import { launchChrome } from './browser.ts';
import type { Proxy } from './netpath.ts';
import { notRealEntries } from './caseentries.ts';
import { checkAnyCase, readAnyCase, type AnyCaseState } from './caseops.ts';
import { isOcflCase } from './casestore.ts';
import { deviceFingerprint } from './device.ts';
import { linesNotReal } from './ocflcase.ts';
import { hasEncryptedFiles, isEncryptedCase } from './casecrypt.ts';
import { UnreadableError } from './ocfl.ts';
import { settle } from './pdfa.ts';
import { CollectionIndex, loadCollection, SearchError } from './search.ts';
import type { TrustedLists } from './trustedlist.ts';
import type { Validator } from './validate.ts';

/** Labels of the check findings printed on the cover. */
const FINDINGS: Readonly<Record<Locale, Readonly<Record<string, string>>>> = {
  de: { notReal: 'Link, Sonderdatei oder falsche Art von Eintrag', logMissing: 'Das Protokoll der Akte fehlt oder ist leer', incomplete: 'Die Akte wurde nicht fertig geschrieben (Markierung .incomplete); sie zählt nicht als Akte', strange: 'Ablage (OCFL), Datei, die dieses Werkzeug dort nicht schreibt', orphan: 'Ablage (OCFL), Datei, die zu keiner Zeile gehört', storage: 'Ablage (OCFL)', log: 'Protokoll', missing: 'fehlt ohne Austragung', unlisted: 'liegt in der Akte, ist aber nicht aufgenommen', changed: 'Manifest geändert', invalid: 'Beleg-Prüfung nicht bestanden', stamps: 'ungültige Zeitstempel im Protokoll', extraStamps: 'ungültige weitere Zeitstempel im Protokoll', chainStamps: 'weitere oder nachträgliche Zeitstempel in Verwahrketten passen nicht zu ihrer Zeile', custody: 'Verwahrkette passt nicht mehr zum Protokoll (gekürzt oder geändert)', handover: 'Übergabe ohne Empfang', role: 'Rolle nicht zugewiesen', noActor: 'Rolle ohne genannte Person', device: 'Gerätesignatur zählt nicht', signature: 'Signatur der Akte', fingerprint: 'Fingerabdruck der Akte weicht ab: erwartet', found: 'gefunden', unregistered: 'Gerät signiert, steht aber nicht im Register (Hinweis)', unconfirmed: 'Geräte-Register nicht durch eine Signatur der Akte bestätigt (Hinweis, z. B. geöffnete Arbeitskopie)' },
  en: { notReal: 'link, special file or wrong kind of entry', logMissing: 'The case log is missing or empty', incomplete: 'The case was not written completely (marker .incomplete); it does not count as a case', strange: 'storage (OCFL), a file this tool does not write there', orphan: 'storage (OCFL), a file that belongs to no line', storage: 'storage (OCFL)', log: 'log', missing: 'missing without removal', unlisted: 'lies in the case but was never added', changed: 'manifest changed', invalid: 'capture check failed', stamps: 'time-stamps in the log not valid', extraStamps: 'further time-stamps in the log not valid', chainStamps: 'extra or later time-stamps in chains of custody do not fit their line', custody: 'chain of custody no longer matches the log (cut back or changed)', handover: 'hand-over not yet received', role: 'role not assigned', noActor: 'role without a named person', device: 'device signature does not count', signature: 'signature of the case', fingerprint: 'fingerprint of the case differs: expected', found: 'found', unregistered: 'device signs but is not in the register (hint)', unconfirmed: 'device register not confirmed by a signature of the case (hint, e.g. an opened working copy)' },
};

/** Result of writing a case report. */
export interface CaseReportResult {
  readonly file: string;
  readonly sha256: string;
  readonly members: number;
  readonly checkOk: boolean;
  readonly selectorHits: number;
  readonly pdfa: PdfAStatus;
}

/** File name of a report made at `now`: sortable, no colons. */
export function caseReportName(now: Date): string {
  return `case-report_${formatIsoWithOffset(now, localOffsetMinutes(now)).slice(0, 19).replace('T', '_').replace(/:/gu, '-')}.pdf`;
}

/**
 * What: Prints HTML to PDF in a fresh browser context with all loading
 *   blocked.
 * Why: The browser lays out tables, fonts and page breaks well and makes a
 *   tagged PDF (headings and tables for screen readers and PDF/A level A).
 * Security/quality: See module comment. The context is closed in every case.
 *   The proxy is handed to the browser start unchanged; `launch` exists so
 *   tests can check that, and is always the real start otherwise.
 */
async function printHtml(html: string, frame: { header: string; footer: string }, chromePath?: string, proxy?: Proxy, launch: typeof launchChrome = launchChrome): Promise<Uint8Array> {
  const browser = await launch(chromePath, proxy);
  try {
    const context = await browser.createBrowserContext();
    try {
      const page = await context.newPage();
      await page.setJavaScriptEnabled(false);
      await page.setRequestInterception(true);
      page.on('request', (request) => {
        void request.abort('blockedbyclient').catch(() => undefined);
      });
      await page.setContent(html, { waitUntil: 'load' });
      return await page.pdf({
        format: 'A4',
        printBackground: false,
        displayHeaderFooter: true,
        headerTemplate: frame.header,
        footerTemplate: frame.footer,
        margin: { top: '18mm', bottom: '18mm', left: '14mm', right: '14mm' },
        tagged: true,
        outline: true,
      });
    } finally {
      await context.close().catch(() => undefined);
    }
  } finally {
    await browser.close().catch(() => undefined);
  }
}

/**
 * What: Gathers everything the report shows.
 * Why: Kept apart from printing, so it can be tested without a browser.
 * Security/quality: The case check and the reading of captures use the
 *   same checks as "case check" and "search".
 */
export async function caseReportInput(dir: string, options: { readonly locale: Locale; readonly lists?: TrustedLists; readonly now?: Date }): Promise<CaseReportInput> {
  if ((await isEncryptedCase(dir)) || (await hasEncryptedFiles(dir))) throw new SearchError('encrypted', dir);
  const found = await notRealEntries(dir);
  let state: AnyCaseState;
  try {
    state = await readAnyCase(dir, { evenNotReal: true });
  } catch (error) {
    if (found.length > 0) throw new SearchError('not-real', found.join(', '));
    throw new SearchError('broken-case', (error as Error).message);
  }
  const lists = options.lists;
  const check = await checkAnyCase(dir, lists);
  // The log itself lies behind a link: there is nothing sure to report.
  if (found.length > 0 && (await isOcflCase(dir)) && (await linesNotReal(dir, found))) throw new SearchError('not-real', found.join(', '));
  if (check.notReal !== undefined && check.restUnchecked === true) throw new SearchError('not-real', check.notReal.join(', '));
  const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
  const collection = await loadCollection([dir], { withStamps: true, evenNotReal: true, ...(anchors === undefined ? {} : { anchors }) });
  const label = FINDINGS[options.locale];
  // Folder of each capture by its identifier, so events that name only the
  // identifier (a continued chain of custody) still show which capture.
  const folders = new Map<string, string>();
  for (const e of state.events) if (e.captureId !== undefined && e.folder !== undefined) folders.set(e.captureId, e.folder);
  // Name and fingerprint of each registered device, so a registration or
  // revocation row can say which device it concerns, and a row signed by a
  // device can name it in words rather than by its bare identifier.
  const deviceNames = new Map<string, string>();
  const verifiedLines = new Set(check.devices?.verifiedLogLines ?? []);
  for (const e of state.events) {
    const d = e.registeredDevice;
    if (d !== undefined) deviceNames.set(d.deviceId, `${d.label === undefined ? '' : `${d.label} `}(${deviceFingerprint(d)})`);
  }
  const problems = [
    ...(check.notReal ?? []).map((p) => `${label['notReal']}: ${p}`),
    ...(check.storage === undefined ? (check.unreadable ?? []) : []).map((p) => `${label['log']}: ${new UnreadableError(p).message}`),
    ...(check.logMissing === true ? [label['logMissing'] as string] : []),
    ...(check.problem === undefined ? [] : [`${label['log']}: ${check.problem}`]),
    ...check.missing.map((f) => `${f}: ${label['missing']}`),
    ...check.unlisted.map((f) => `${f}: ${label['unlisted']}`),
    ...check.changed.map((f) => `${f}: ${label['changed']}`),
    ...check.invalid.map((f) => `${f}: ${label['invalid']}`),
    ...(check.stamps.invalid > 0 ? [`${check.stamps.invalid} ${label['stamps']}`] : []),
    // Every reason the check can fail for is named, so a "failed" on the
    // cover is never left without a finding (stamps, chains, device and
    // case signatures, fingerprint); open hand-overs, role hints,
    // unregistered devices and a device register no signature of the case
    // confirms do not fail the check but are listed too.
    ...((check.stamps.extraInvalid ?? 0) > 0 ? [`${check.stamps.extraInvalid ?? 0} ${label['extraStamps']}`] : []),
    ...((check.stamps.chainInvalid ?? 0) > 0 ? [`${check.stamps.chainInvalid ?? 0} ${label['chainStamps']}`] : []),
    ...(check.incomplete === true ? [label['incomplete'] as string] : []),
    ...(check.storage?.problems ?? []).slice(0, Math.max(0, (check.storage?.problems.length ?? 0) - (check.storage?.strange?.length ?? 0) - (check.storage?.orphans?.length ?? 0))).map((p) => `${label['storage']}: ${p}`),
    ...(check.storage?.strange ?? []).map((p) => `${label['strange']}: ${p}`),
    ...(check.storage?.orphans ?? []).map((p) => `${label['orphan']}: ${p}`),
    ...(check.custodyMismatch ?? []).map((f) => `${f}: ${label['custody']}`),
    ...(check.openHandovers ?? []).map((n) => `#${n}: ${label['handover']}`),
    ...(check.devices?.problems ?? []).map((p) => `${label['device']}: ${p}`),
    ...(check.signatures?.problems ?? []).map((p) => `${label['signature']}: ${p}`),
    ...(check.fingerprintMismatch === undefined ? [] : [`${label['fingerprint']} ${check.fingerprintMismatch.expected}, ${label['found']} ${check.fingerprintMismatch.found === '' ? '–' : check.fingerprintMismatch.found}`]),
    ...(check.devices?.unregistered ?? []).map((d) => `${d.fingerprint}: ${label['unregistered']}`),
    ...(check.signatures?.unconfirmedRegister ?? []).map((n) => `#${n}: ${label['unconfirmed']}`),
    ...(check.roleHints ?? []).map((r) => `${r.source === 'custody' ? `${(r.captureId === undefined ? undefined : folders.get(r.captureId)) ?? r.captureId ?? ''} ` : ''}#${r.seq}: ${label[r.kind === 'no-actor' ? 'noActor' : 'role']}`),
  ];
  const index = await CollectionIndex.build(collection.captures);
  try {
    const hits = index.selectorHits(collection.selectors);
    const events = await Promise.all(
      state.events.map(async (e) => ({
        seq: e.seq,
        at: e.at,
        action: e.action,
        ...(e.folder !== undefined ? { folder: e.folder } : e.captureId !== undefined && folders.has(e.captureId) ? { folder: folders.get(e.captureId) as string } : {}),
        ...(e.answers === undefined ? {} : { answers: e.answers.seq }),
        ...(e.registeredDevice !== undefined ? { device: deviceNames.get(e.registeredDevice.deviceId) ?? e.registeredDevice.deviceId } : e.revokedDevice !== undefined ? { device: deviceNames.get(e.revokedDevice) ?? e.revokedDevice } : {}),
        ...(e.reason === undefined ? {} : { reason: e.reason }),
        // "Signed by" only where the check verified the device signature and
        // it counts; otherwise the line merely names a device.
        ...(e.device === undefined ? {} : verifiedLines.has(e.seq) ? { signedBy: deviceNames.get(e.device) ?? e.device } : { namesDevice: deviceNames.get(e.device) ?? e.device }),
        ...(e.actor === undefined ? {} : { actor: e.actor }),
        ...(e.performerRole === undefined ? {} : { performerRole: e.performerRole }),
        // On a device registration the target is the owner, not a recipient.
        ...(e.target === undefined ? {} : e.action === 'device-added' ? { owner: e.target } : { target: e.target }),
        ...(e.location === undefined ? {} : { location: e.location }),
        ...(e.note === undefined ? {} : { note: e.note }),
        members: e.members,
        stamped: await state.logStamped(e.seq),
      })),
    );
    const now = options.now ?? new Date();
    return {
      locale: options.locale,
      createdAt: formatIsoWithOffset(now, localOffsetMinutes(now)),
      tool: `${TOOL_NAME} ${TOOL_VERSION}`,
      caseId: state.caseId,
      ...(state.title === undefined ? {} : { caseTitle: state.title }),
      caseCreatedAt: state.createdAt,
      check: { ok: check.ok, members: check.members, events: check.events, ...(check.root === undefined ? {} : { root: check.root }), stampsValid: check.stamps.valid, stampsInvalid: check.stamps.invalid, problems },
      captures: collection.captures.map((c, i) => {
        const mine = collection.selectors.filter((s) => hits.get(s)?.has(i) === true);
        return {
          folder: c.id,
          ...(c.captureId === undefined ? {} : { captureId: c.captureId }),
          title: index.markText(c.title, mine),
          url: c.url,
          retrievedAt: c.retrievedAt,
          tlp: c.tlp,
          manifestSha256: c.manifestSha256,
          ...(c.timestamp === undefined ? {} : { timestampedAt: formatIsoWithOffset(c.timestamp.genTime, localOffsetMinutes(c.timestamp.genTime)) }),
          ...(c.timestamp?.qualified === undefined ? {} : { qualified: c.timestamp.qualified }),
          selectors: mine.map(displaySelector),
        };
      }),
      selectors: collection.selectors.map((s) => ({ value: s.value, kind: s.kind, addedAt: s.addedAt, rows: [...(hits.get(s) ?? [])].sort((a, b) => a - b).map((i) => i + 1) })),
      events,
      skipped: collection.skipped,
    };
  } finally {
    index.close();
  }
}

/**
 * What: Writes the case report as PDF/A-2.
 * Why: Entry point of "case report".
 * Security/quality: See module comment.
 */
export async function writeCaseReport(dir: string, options: { readonly locale: Locale; readonly validator: Validator; readonly out?: string; readonly chromePath?: string; readonly proxy?: Proxy; readonly lists?: TrustedLists; readonly now?: Date; readonly launch?: typeof launchChrome }): Promise<CaseReportResult> {
  const now = options.now ?? new Date();
  const input = await caseReportInput(dir, { locale: options.locale, now, ...(options.lists === undefined ? {} : { lists: options.lists }) });
  const raw = await printHtml(caseReportHtml(input), caseReportFrame(input), options.chromePath, options.proxy, options.launch);
  const title = `${options.locale === 'de' ? 'Fallbericht' : 'Case report'} – ${input.caseTitle ?? input.caseId}`;
  const info: PdfDocumentInfo = {
    title,
    subject: `${options.locale === 'de' ? 'Akte' : 'Case'} ${input.caseId}`,
    keywords: [input.caseId, input.createdAt],
    creator: `${TOOL_NAME} ${TOOL_VERSION}`,
    creationDate: now,
    creationDatePdf: formatPdfDate(now, localOffsetMinutes(now)),
  };
  const settled = await settle(2, options.validator.kind === 'none' ? 'U' : 'A', (level) => toPdfA(raw, info, { part: 2, level }), options.validator);
  const file = options.out ?? join(dir, caseReportName(now));
  await writeFile(file, settled.bytes, { flag: 'wx', mode: 0o600 });
  return {
    file,
    sha256: createHash('sha256').update(settled.bytes).digest('hex'),
    members: input.captures.length,
    checkOk: input.check.ok,
    selectorHits: input.selectors.filter((s) => s.rows.length > 0).length,
    pdfa: settled.status,
  };
}
