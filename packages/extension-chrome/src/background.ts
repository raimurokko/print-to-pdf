/**
 * What: Service worker of the Chrome extension. A click on the toolbar button
 *   saves the open tab as a capture folder (PDF, JSON record, manifest) in
 *   the downloads folder.
 * Why: In the user's own browser, pages show the content the user is signed
 *   in to and has already dismissed cookie banners for; a headless browser
 *   cannot do that.
 * Security/quality: Uses the debugger permission only for the clicked tab and
 *   only for the time of one capture; it detaches in every case, which also
 *   removes Chrome's yellow "debugging" bar. No data leaves the computer.
 */
import {
  articleFileFor, buildCaptureLog, buildManifest, buildWacz, CAPTURE_LOG_NAME, formatIsoWithOffset, summariseTdm, CAPTURE_REPORT_NAME, captureEffectsFor, captureReport, NetworkRecorder, StepLog, redactUrlSecrets, TOOL_NAME, TOOL_VERSION, type Exchange, bundleFileName, bundleFolderName, capturePage, evidenceForCapture, evidenceToJson, localeFromTag, manifestToJson,
  MANIFEST_NAME, mediaTypeOf, TIMESTAMP_NAME, pdfa3Copy, sha1Hex, sha256Hex, type BundleFile, type Capture, type CdpSend, type EvidenceFile, type FileRole, type PdfAStatus, type PdfAttachment,
} from '@print-to-pdf/core';
import { baseName, dataUrl, waitForDownload } from './downloads.ts';
import { downloadPath, FULL_CAPTURE_KEY, loadCollector, loadFullCapture, loadSubfolder, loadTimestamp, loadTlp, TLP_KEY } from './settings.ts';
import { AUTHORITY_ORIGINS, stampManifest } from './timestamp.ts';

/** Page-reading script, put in by the build (see build.ts). */
declare const __PTP_EXTRACTOR__: string;

/** Web archive limits in the extension (kept in the service worker's memory). */
const ARCHIVE_MAX_BODY = 25 * 1024 * 1024;
const ARCHIVE_MAX_TOTAL = 100 * 1024 * 1024;

/** Longest wait for the page to load again before archiving. */
const RELOAD_TIMEOUT_MS = 60_000;
/** Extra time after loading, for late requests (images, fonts). */
const SETTLE_MS = 2500;

/** Per-tab protocol events (see debuggerEvents). */
interface TabEvents {
  readonly on: (event: string, handler: (params: any) => void) => void;
  readonly dispose: () => void;
}

/**
 * What: Turns the debugger's global event stream into per-tab handlers.
 * Why: The web archive recorder listens to protocol events by name.
 * Security/quality: Only events of the one tab being saved are passed on;
 *   the listener is always removed afterwards.
 */
function debuggerEvents(tabId: number): TabEvents {
  const handlers = new Map<string, Array<(params: any) => void>>();
  const listener = (source: chrome.debugger.Debuggee, method: string, params?: object) => {
    if (source.tabId !== tabId) return;
    for (const handler of handlers.get(method) ?? []) handler(params);
  };
  chrome.debugger.onEvent.addListener(listener);
  return {
    on: (event, handler) => {
      handlers.set(event, [...(handlers.get(event) ?? []), handler]);
    },
    dispose: () => chrome.debugger.onEvent.removeListener(listener),
  };
}

/**
 * What: Loads the page again (bypassing the cache) and waits until it has
 *   loaded and settled.
 * Why: A web archive must see every answer from the start; the page the
 *   user is looking at was loaded before recording could begin.
 * Security/quality: Time limit, so a page that never finishes loading
 *   cannot block the extension.
 */
async function reloadAndWait(send: CdpSend, events: TabEvents): Promise<void> {
  const before = await currentUrl(send);
  await send('Page.enable');
  let timer: ReturnType<typeof setTimeout> | undefined;
  const loaded = new Promise<void>((resolve, reject) => {
    timer = setTimeout(() => reject(new Error(chrome.i18n.getMessage('errorReloadTimeout'))), RELOAD_TIMEOUT_MS);
    events.on('Page.loadEventFired', () => resolve());
  });
  try {
    await send('Page.reload', { ignoreCache: true });
    await loaded;
  } finally {
    clearTimeout(timer);
  }
  await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
  // After the reload the page must be the same address (not a sign-in page
  // or another redirect target); otherwise the archive would mix two pages.
  if ((await currentUrl(send)) !== before) throw new Error(chrome.i18n.getMessage('errorPageChanged'));
}

/**
 * What: Reads the tab's current address from the navigation history.
 * Why: Compared before and after the reload.
 * Security/quality: Comes from the browser, not from page scripts.
 */
async function currentUrl(send: CdpSend): Promise<string> {
  const history = (await send('Page.getNavigationHistory')) as { currentIndex?: number; entries?: Array<{ url?: string }> };
  return history.entries?.[history.currentIndex ?? -1]?.url ?? '';
}

/** Protocol version requested when attaching. */
const PROTOCOL_VERSION = '1.3';

/** Tabs with a capture in progress; a second click waits for the first. */
const busyTabs = new Set<number>();

/**
 * What: Shows a short status on the toolbar button and as its tooltip.
 * Why: The extension has no window; badge and tooltip are the feedback.
 * Security/quality: Only fixed texts and file names are shown.
 */
async function showStatus(tabId: number, badge: string, colour: string, title: string): Promise<void> {
  await chrome.action.setBadgeBackgroundColor({ tabId, color: colour });
  await chrome.action.setBadgeText({ tabId, text: badge });
  await chrome.action.setTitle({ tabId, title });
}

/**
 * What: Hands one file of the capture folder to the download manager and
 *   describes the file that was really written.
 * Why: Chrome settles the final name only while downloading; the record and
 *   the manifest must name the real file.
 * Security/quality: Files are built here as data URLs, never fetched from
 *   the page. "uniquify" makes Chrome add " (1)" instead of overwriting.
 */
async function downloadAny(folderPath: string, name: string, role: FileRole, bytes: Uint8Array, pdfa?: PdfAStatus): Promise<{ file: BundleFile; downloadId: number }> {
  const downloadId = await chrome.downloads.download({
    url: dataUrl(mediaTypeOf(role), bytes),
    filename: `${folderPath}/${name}`,
    conflictAction: 'uniquify',
    saveAs: false,
  });
  const path = baseName(await waitForDownload(downloadId));
  return {
    downloadId,
    file: {
      path, sha256: await sha256Hex(bytes), sizeBytes: bytes.byteLength, mediaType: mediaTypeOf(role), role,
      ...(pdfa === undefined ? {} : { pdfa }),
    },
  };
}

/**
 * What: Downloads one more file into a folder this capture already owns.
 * Why: Inside its own folder every file must get exactly its name; a
 *   renamed file would mean another capture is writing into the same
 *   folder.
 * Security/quality: Fails instead of mixing two captures.
 */
async function download(folderPath: string, name: string, role: FileRole, bytes: Uint8Array, pdfa?: PdfAStatus): Promise<BundleFile> {
  const { file } = await downloadAny(folderPath, name, role, bytes, pdfa);
  if (file.path !== name) throw new Error(chrome.i18n.getMessage('errorFolderTaken'));
  return file;
}

/**
 * What: Downloads bytes that are not one of the listed capture files (the
 *   time-stamp answer).
 * Why: Same rules as for the other files of the folder.
 * Security/quality: Fails if Chrome had to rename the file.
 */
async function downloadRaw(folderPath: string, name: string, mediaType: string, bytes: Uint8Array): Promise<void> {
  const downloadId = await chrome.downloads.download({ url: dataUrl(mediaType, bytes), filename: `${folderPath}/${name}`, conflictAction: 'uniquify', saveAs: false });
  if (baseName(await waitForDownload(downloadId)) !== name) throw new Error(chrome.i18n.getMessage('errorFolderTaken'));
}

/**
 * What: Claims a fresh capture folder by saving the PDF into it.
 * Why: The extension cannot create or test folders. If Chrome has to rename
 *   the PDF, the folder is already used (same page saved twice in one
 *   second); that file is removed again and the next name " (1)" is tried.
 * Security/quality: Never writes a second capture into an existing folder.
 */
async function claimFolder(capture: Capture, subfolder: string, pdfa: PdfAStatus): Promise<{ id: string; folderPath: string; pdf: BundleFile }> {
  const name = bundleFileName(capture.baseName, 'evidence-pdf', pdfa.target);
  for (let counter = 0; counter < 10; counter += 1) {
    const id = bundleFolderName(capture.baseName, capture.retrievedAt, capture.offsetMinutes, counter);
    const folderPath = downloadPath(subfolder, id);
    const { file, downloadId } = await downloadAny(folderPath, name, 'evidence-pdf', capture.pdf, pdfa);
    if (file.path === name) return { id, folderPath, pdf: file };
    await chrome.downloads.removeFile(downloadId).catch(() => undefined);
    await chrome.downloads.erase({ id: downloadId }).catch(() => undefined);
  }
  throw new Error(chrome.i18n.getMessage('errorFolderTaken'));
}

/**
 * What: Saves one tab: attach, capture, detach, then download the PDF/A-2
 *   file, the JSON record, the PDF/A-3 copy (with the record embedded) and
 *   the manifest into a new capture folder.
 * Why: Order matters (the Markdown text, if an article was found, comes
 *   right after the PDF): the record names the PDF's final file name, the
 *   PDF/A-3 copy embeds the finished record, the manifest lists all of them
 *   with their checksums. The browser cannot run a PDF/A validator, so both
 *   files are marked "not validated"; the command line can check them later.
 * Security/quality: Files go to the chosen subfolder inside Downloads,
 *   which is cleaned again before use. Detaches in a finally block. Pages
 *   that are not http or https are refused by the shared capture code before
 *   anything is printed.
 */
export async function captureTab(tabId: number, options: { readonly reloadForArchive?: boolean } = {}): Promise<{ name: string; warning?: string }> {
  const locale = localeFromTag(chrome.i18n.getUILanguage());
  const target: chrome.debugger.Debuggee = { tabId };
  // Read once, so the whole capture follows one decision.
  const full = await loadFullCapture();
  // The web archive holds the user's own view; it is only offered while
  // the full capture (double opt-in) is on.
  if (options.reloadForArchive === true && !full) throw new Error(chrome.i18n.getMessage('errorArchiveNeedsFull'));
  const archive = options.reloadForArchive === true;
  // Step log for capture-log.json (no names, no paths, no page content).
  const log = new StepLog();
  try {
    await log.run('attach-debugger', () => chrome.debugger.attach(target, PROTOCOL_VERSION));
  } catch {
    throw new Error(chrome.i18n.getMessage('errorAttach'));
  }
  let capture;
  let exchanges: readonly Exchange[] | undefined;
  let recorder: NetworkRecorder | undefined;
  const events = debuggerEvents(tabId);
  try {
    const send: CdpSend = (method, params) => chrome.debugger.sendCommand(target, method, params);
    // Recording starts before the second load. In the user's own view,
    // sign-in headers and request bodies are dropped and secrets in
    // addresses replaced; lower limits keep the service worker's memory in
    // bounds.
    recorder = archive
      ? await NetworkRecorder.start({ on: events.on, send }, { stripCredentials: true, maxBody: ARCHIVE_MAX_BODY, maxTotal: ARCHIVE_MAX_TOTAL })
      : undefined;
    if (archive) await log.run('reload-for-web-archive', () => reloadAndWait(send, events));
    else log.skip('reload-for-web-archive', 'not asked');
    const tlp = await loadTlp();
    capture = await log.run(
      'print-and-read-page',
      () => capturePage(send, { locale, tlp, extractor: __PTP_EXTRACTOR__, mhtml: full, screenshot: full }),
      (c) => `PDF ${c.pdf.byteLength} bytes${c.mhtml === undefined ? '' : ', MHTML'}${c.screenshot === undefined ? '' : ', screenshot'}${c.page === undefined ? '' : ', text'}`,
    );
    exchanges = recorder === undefined ? undefined : await log.run('record-web-archive', () => (recorder as NetworkRecorder).finish(), (x) => `${x.length} answers`);
  } catch (error) {
    if (error instanceof TypeError && /http and https/u.test(error.message)) throw new Error(chrome.i18n.getMessage('errorNotWeb'));
    if (error instanceof Error && error.name === 'PageChangedError') throw new Error(chrome.i18n.getMessage('errorPageChanged'));
    throw error;
  } finally {
    events.dispose();
    await chrome.debugger.detach(target).catch(() => undefined);
  }


  // An archive was asked for: an empty one is an error, not a silent gap.
  if (archive && (exchanges === undefined || exchanges.length === 0)) throw new Error(chrome.i18n.getMessage('errorArchiveEmpty'));
  const pdfa: PdfAStatus = { target: capture.pdfaLevel === 'A' ? '2a' : capture.pdfaLevel === 'B' ? '2b' : '2u', validated: false };
  const { id, folderPath, pdf } = await claimFolder(capture, await loadSubfolder(), pdfa);
  const recordFiles: EvidenceFile[] = [{ role: 'evidence-pdf', fileName: pdf.path, sha256: pdf.sha256, sha1: await sha1Hex(capture.pdf), sizeBytes: pdf.sizeBytes, pdfa }];
  // The extension reads only the page's own TDMRep meta elements: it makes
  // no extra requests, and header fields of the page are not available to
  // it without broader permissions.
  const tdmFindings = capture.tdmMeta === undefined ? [] : [{ source: 'html-meta' as const, url: capture.finalUrl, ...capture.tdmMeta }];
  const tdm = summariseTdm(
    tdmFindings,
    [
      { source: 'html-meta', outcome: capture.page === undefined ? 'not-available' : capture.tdmMeta === undefined ? 'nothing' : 'found' },
      { source: 'http-header', outcome: 'not-available' },
      { source: 'tdmrep-file', outcome: 'off' },
      { source: 'robots-txt', outcome: 'off' },
    ],
    formatIsoWithOffset(capture.retrievedAt, capture.offsetMinutes),
  );
  const articleBytes = articleFileFor(capture, { tdm });
  const extra: BundleFile[] = [];
  if (articleBytes !== undefined) {
    const md = await download(folderPath, bundleFileName(capture.baseName, 'article-markdown'), 'article-markdown', articleBytes);
    extra.push(md);
    recordFiles.push({ role: 'article-markdown', fileName: md.path, sha256: md.sha256, sizeBytes: md.sizeBytes, derived: true });
  }
  const recorded = exchanges;
  const finalCapture = capture;
  const wacz = recorded === undefined || recorded.length === 0
    ? undefined
    : await log.run('build-web-archive', () => buildWacz(recorded, { url: redactUrlSecrets(finalCapture.finalUrl).url, title: finalCapture.title, date: finalCapture.retrievedAt, software: `${TOOL_NAME} ${TOOL_VERSION}` }), (b) => `${b.byteLength} bytes`);
  for (const [role, bytes] of [['mhtml', capture.mhtml], ['screenshot', capture.screenshot], ['wacz', wacz]] as const) {
    if (bytes === undefined) continue;
    const file = await download(folderPath, bundleFileName(capture.baseName, role), role, bytes);
    extra.push(file);
    recordFiles.push({ role, fileName: file.path, sha256: file.sha256, sizeBytes: file.sizeBytes });
  }
  const privateView = capture.mhtml !== undefined || capture.screenshot !== undefined || wacz !== undefined;
  // One fixed identifier per capture, shared by record, manifest and log.
  const captureId = crypto.randomUUID();
  const record = evidenceForCapture(capture, {
    id,
    captureId,
    captureEffects: captureEffectsFor({
      source: 'extension',
      ...(archive ? { reloadedForArchive: true } : {}),
      ...(capture.finalUrlRedacted === true ? { finalUrlRedacted: true } : {}),
    }),
    files: recordFiles,
    ...(privateView ? { privateViewCapture: true } : {}),
    ...(archive ? { reloadedForArchive: true } : {}),
    ...(recorder === undefined || exchanges === undefined
      ? {}
      : { webArchive: { answers: exchanges.length, skippedAnswers: recorder.skipped, credentialsRemoved: true, redactedAddresses: recorder.redacted } }),
    source: 'extension',
    adBlocking: { mode: 'browser' },
    // Pseudonym and persona from the options page, like --collector/--persona.
    collector: await loadCollector(),
    tdm,
  });
  log.note('write-record', `${recordFiles.length} files listed`);
  const jsonBytes = new TextEncoder().encode(evidenceToJson(record));
  const json = await download(folderPath, bundleFileName(capture.baseName, 'evidence-json'), 'evidence-json', jsonBytes);
  const attachments: PdfAttachment[] = [
    { name: json.path, mediaType: 'application/json', data: jsonBytes, description: 'Evidence record (JSON) for this capture', relationship: 'Data' },
  ];
  const markdownFile = extra.find((file) => file.role === 'article-markdown');
  if (articleBytes !== undefined && markdownFile !== undefined) {
    attachments.push({
      name: markdownFile.path, mediaType: 'text/markdown', data: articleBytes,
      description: 'Article text (Markdown), derived from the page; untrusted content', relationship: 'Alternative',
    });
  }
  const copyBytes = await log.run('build-pdfa3-copy', () => pdfa3Copy(finalCapture, finalCapture.pdfaLevel, attachments), (b) => `${b.byteLength} bytes`);
  const copyTarget = pdfa.target.replace('2', '3') as PdfAStatus['target'];
  const copy = await download(folderPath, bundleFileName(capture.baseName, 'evidence-pdfa3', copyTarget), 'evidence-pdfa3', copyBytes, {
    target: pdfa.target.replace('2', '3') as PdfAStatus['target'],
    validated: false,
  });
  // The capture log is listed in the manifest, so a time-stamp covers it.
  const stampOn = await loadTimestamp(AUTHORITY_ORIGINS);
  const platform = await chrome.runtime.getPlatformInfo();
  const browserVersion = /Chrome\/[\d.]+/u.exec(navigator.userAgent)?.[0] ?? 'Chrome';
  const captureLog = buildCaptureLog({
    id,
    captureId,
    source: 'extension',
    environment: { os: platform.os, arch: platform.arch, runtime: `extension ${chrome.runtime.getManifest().version}`, browser: browserVersion },
    settings: {
      fullCapture: full,
      webArchive: archive,
      timestamp: stampOn,
      timestampAuthorities: stampOn ? 'Sectigo, DigiCert' : 'off',
      adBlocking: 'browser (as the user sees the page)',
      tlp: record.marking.tlp,
      locale,
    },
    steps: log.steps,
  });
  const logFile = await download(folderPath, CAPTURE_LOG_NAME, 'capture-log', new TextEncoder().encode(`${JSON.stringify(captureLog, null, 2)}\n`));
  // Readable technical report (Berkeley Protocol, Annex IV layout).
  const reportFile = await download(
    folderPath,
    CAPTURE_REPORT_NAME,
    'capture-report',
    new TextEncoder().encode(captureReport(record, captureLog, [pdf, ...extra, json, copy, logFile], locale, false)),
  );
  const manifest = buildManifest({
    id, captureId, createdAt: capture.retrievedAt, offsetMinutes: capture.offsetMinutes, tlp: record.marking.tlp, files: [pdf, ...extra, json, copy, logFile, reportFile],
    ...(privateView ? { privateViewCapture: true } : {}),
  });
  const manifestBytes = new TextEncoder().encode(manifestToJson(manifest));
  await download(folderPath, MANIFEST_NAME, 'evidence-json', manifestBytes);
  // A bot check page instead of the content outweighs every other warning:
  // the capture shows only that page.
  const botCheck = capture.notes.some((n) => n.kind === 'bot-check') ? chrome.i18n.getMessage('warnBotCheck') : undefined;
  const redacted = capture.notes.some((n) => n.kind === 'address-redacted') ? chrome.i18n.getMessage('noteAddressRedacted') : undefined;
  const withBotCheck = (warning?: string): { name: string; warning?: string } => {
    const all = [botCheck, warning, redacted].filter((w): w is string => w !== undefined);
    return all.length === 0 ? { name: `${id}/${pdf.path}` } : { name: `${id}/${pdf.path}`, warning: all.join('\n') };
  };
  // Time-stamp over the finished manifest, only if switched on and allowed.
  if (stampOn) {
    const stamp = await stampManifest(manifestBytes);
    // The capture is complete either way: a missing time-stamp is a warning.
    if (stamp.response === undefined) return withBotCheck(chrome.i18n.getMessage('errorTimestamp', [stamp.errors.join('; ')]));
    await downloadRaw(folderPath, TIMESTAMP_NAME, 'application/timestamp-reply', stamp.response);
    if (stamp.overHttp === true) return withBotCheck(chrome.i18n.getMessage('warnTimestampHttp'));
  }
  return withBotCheck();
}

/**
 * What: Handles a click on the toolbar button.
 * Why: Shows progress and the result for the clicked tab.
 * Security/quality: Ignores clicks while the same tab is still being saved;
 *   error texts are reduced to their first line.
 */
async function onClick(tab: chrome.tabs.Tab, options: { readonly reloadForArchive?: boolean } = {}): Promise<void> {
  const tabId = tab.id;
  if (tabId === undefined || busyTabs.has(tabId)) return;
  busyTabs.add(tabId);
  try {
    await showStatus(tabId, '…', '#555555', chrome.i18n.getMessage('busy'));
    const result = await captureTab(tabId, options);
    if (result.warning === undefined) await showStatus(tabId, 'OK', '#1a7f37', chrome.i18n.getMessage('saved', [result.name]));
    else await showStatus(tabId, 'OK', '#bc4c00', `${chrome.i18n.getMessage('saved', [result.name])}\n${result.warning}`);
  } catch (error) {
    const reason = error instanceof Error ? (error.message.split('\n')[0] ?? '') : String(error);
    await showStatus(tabId, '!', '#cf222e', chrome.i18n.getMessage('errorGeneric', [reason]));
  } finally {
    busyTabs.delete(tabId);
  }
  // While the full capture is on, its warning must come back on this tab
  // after the short result display.
  if (await loadFullCapture()) setTimeout(() => void showIndicator(tabId), RESULT_DISPLAY_MS);
}

/** How long a result stays on the button before the "ON" warning returns. */
const RESULT_DISPLAY_MS = 6000;
/** Badge colour of the "ON" warning. */
const FULL_CAPTURE_COLOUR = '#bc4c00';

chrome.action.onClicked.addListener((tab) => {
  void onClick(tab);
});

/** Id of the menu entry "reload and save with web archive". */
const ARCHIVE_MENU_ID = 'reload-with-archive';

/**
 * What: Shows the menu entry "reload and save with web archive" on the
 *   toolbar button's right-click menu, only while the full capture is on.
 * Why: The web archive holds the user's own view, like MHTML and the
 *   screenshot; it falls under the same double opt-in. Without the
 *   opt-in the entry does not exist at all.
 * Security/quality: The menu is rebuilt from the stored setting (read
 *   inside the queue, so the latest state wins), so it can never be left
 *   over after switching off; captureTab checks the setting again anyway.
 */
async function syncArchiveMenu(): Promise<void> {
  // Changes run one after the other, so two quick switches cannot leave a
  // stale entry or create a duplicate.
  menuQueue = menuQueue.then(async () => {
    await chrome.contextMenus.removeAll();
    if (!(await loadFullCapture())) return;
    await new Promise<void>((resolve) => {
      chrome.contextMenus.create({ id: ARCHIVE_MENU_ID, title: chrome.i18n.getMessage('menuArchive'), contexts: ['action'] }, () => {
        void chrome.runtime.lastError;
        resolve();
      });
    });
  }).catch(() => undefined);
  await menuQueue;
}

/** Serialises menu changes (see syncArchiveMenu). */
let menuQueue: Promise<void> = Promise.resolve();

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === ARCHIVE_MENU_ID && tab !== undefined) void onClick(tab, { reloadForArchive: true });
});

/**
 * What: Shows the current settings on the toolbar button: the TLP label in
 *   the tooltip and, while the full capture is on, an orange "ON" badge and
 *   a warning in the tooltip.
 * Why: Before saving, the user should see which label the next capture
 *   carries, and must always see that MHTML and screenshot of their own view
 *   are switched on.
 * Security/quality: Fixed texts plus one of the five known labels. With a
 *   tab id, only that tab is reset (after a result was shown); without, the
 *   default for all tabs is set.
 */
async function showIndicator(tabId?: number): Promise<void> {
  const tlp = await loadTlp();
  const full = await loadFullCapture();
  const scope = tabId === undefined ? {} : { tabId };
  await chrome.action.setTitle({ ...scope, title: chrome.i18n.getMessage(full ? 'actionTitleFull' : 'actionTitleTlp', [tlp]) });
  await chrome.action.setBadgeBackgroundColor({ ...scope, color: FULL_CAPTURE_COLOUR });
  await chrome.action.setBadgeText({ ...scope, text: full ? chrome.i18n.getMessage('badgeOn') : '' });
  if (tabId === undefined) await syncArchiveMenu();
}

chrome.runtime.onStartup.addListener(() => void showIndicator());
chrome.runtime.onInstalled.addListener(() => void showIndicator());
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && (TLP_KEY in changes || FULL_CAPTURE_KEY in changes)) void showIndicator();
  // Tabs that still show an old result must show the new state at once.
  if (area === 'local' && FULL_CAPTURE_KEY in changes) {
    void chrome.tabs.query({}).then((tabs) => {
      for (const tab of tabs) if (tab.id !== undefined && !busyTabs.has(tab.id)) void showIndicator(tab.id);
    });
  }
});
