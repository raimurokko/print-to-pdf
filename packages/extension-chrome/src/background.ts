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
  articleFileFor, buildManifest, bundleFileName, bundleFolderName, capturePage, evidenceForCapture, evidenceToJson, localeFromTag, manifestToJson,
  MANIFEST_NAME, mediaTypeOf, pdfa3Copy, sha256Hex, type BundleFile, type Capture, type CdpSend, type EvidenceFile, type FileRole, type PdfAStatus, type PdfAttachment,
} from '@print-to-pdf/core';
import { baseName, dataUrl, waitForDownload } from './downloads.ts';
import { downloadPath, FULL_CAPTURE_KEY, loadFullCapture, loadSubfolder, loadTlp, TLP_KEY } from './settings.ts';

/** Page-reading script, put in by the build (see build.ts). */
declare const __PTP_EXTRACTOR__: string;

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
 * What: Claims a fresh capture folder by saving the PDF into it.
 * Why: The extension cannot create or test folders. If Chrome has to rename
 *   the PDF, the folder is already used (same page saved twice in one
 *   second); that file is removed again and the next name " (1)" is tried.
 * Security/quality: Never writes a second capture into an existing folder.
 */
async function claimFolder(capture: Capture, subfolder: string, pdfa: PdfAStatus): Promise<{ id: string; folderPath: string; pdf: BundleFile }> {
  const name = bundleFileName(capture.baseName, 'evidence-pdf');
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
export async function captureTab(tabId: number): Promise<string> {
  const locale = localeFromTag(chrome.i18n.getUILanguage());
  const target: chrome.debugger.Debuggee = { tabId };
  try {
    await chrome.debugger.attach(target, PROTOCOL_VERSION);
  } catch {
    throw new Error(chrome.i18n.getMessage('errorAttach'));
  }
  // Read once, so the whole capture follows one decision.
  const full = await loadFullCapture();
  let capture;
  try {
    const send: CdpSend = (method, params) => chrome.debugger.sendCommand(target, method, params);
    capture = await capturePage(send, { locale, tlp: await loadTlp(), extractor: __PTP_EXTRACTOR__, mhtml: full, screenshot: full });
  } catch (error) {
    if (error instanceof TypeError) throw new Error(chrome.i18n.getMessage('errorNotWeb'));
    if (error instanceof Error && error.name === 'PageChangedError') throw new Error(chrome.i18n.getMessage('errorPageChanged'));
    throw error;
  } finally {
    await chrome.debugger.detach(target).catch(() => undefined);
  }


  const pdfa: PdfAStatus = { target: capture.pdfaLevel === 'A' ? '2a' : capture.pdfaLevel === 'B' ? '2b' : '2u', validated: false };
  const { id, folderPath, pdf } = await claimFolder(capture, await loadSubfolder(), pdfa);
  const recordFiles: EvidenceFile[] = [{ role: 'evidence-pdf', fileName: pdf.path, sha256: pdf.sha256, sizeBytes: pdf.sizeBytes, pdfa }];
  const articleBytes = articleFileFor(capture);
  const extra: BundleFile[] = [];
  if (articleBytes !== undefined) {
    const md = await download(folderPath, bundleFileName(capture.baseName, 'article-markdown'), 'article-markdown', articleBytes);
    extra.push(md);
    recordFiles.push({ role: 'article-markdown', fileName: md.path, sha256: md.sha256, sizeBytes: md.sizeBytes, derived: true });
  }
  for (const [role, bytes] of [['mhtml', capture.mhtml], ['screenshot', capture.screenshot]] as const) {
    if (bytes === undefined) continue;
    const file = await download(folderPath, bundleFileName(capture.baseName, role), role, bytes);
    extra.push(file);
    recordFiles.push({ role, fileName: file.path, sha256: file.sha256, sizeBytes: file.sizeBytes });
  }
  const privateView = capture.mhtml !== undefined || capture.screenshot !== undefined;
  const record = evidenceForCapture(capture, {
    id,
    files: recordFiles,
    ...(privateView ? { privateViewCapture: true } : {}),
    source: 'extension',
    adBlocking: { mode: 'browser' },
  });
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
  const copyBytes = await pdfa3Copy(capture, capture.pdfaLevel, attachments);
  const copy = await download(folderPath, bundleFileName(capture.baseName, 'evidence-pdfa3'), 'evidence-pdfa3', copyBytes, {
    target: pdfa.target.replace('2', '3') as PdfAStatus['target'],
    validated: false,
  });
  const manifest = buildManifest({
    id, createdAt: capture.retrievedAt, offsetMinutes: capture.offsetMinutes, tlp: record.marking.tlp, files: [pdf, ...extra, json, copy],
    ...(privateView ? { privateViewCapture: true } : {}),
  });
  await download(folderPath, MANIFEST_NAME, 'evidence-json', new TextEncoder().encode(manifestToJson(manifest)));
  return `${id}/${pdf.path}`;
}

/**
 * What: Handles a click on the toolbar button.
 * Why: Shows progress and the result for the clicked tab.
 * Security/quality: Ignores clicks while the same tab is still being saved;
 *   error texts are reduced to their first line.
 */
async function onClick(tab: chrome.tabs.Tab): Promise<void> {
  const tabId = tab.id;
  if (tabId === undefined || busyTabs.has(tabId)) return;
  busyTabs.add(tabId);
  try {
    await showStatus(tabId, '…', '#555555', chrome.i18n.getMessage('busy'));
    const name = await captureTab(tabId);
    await showStatus(tabId, 'OK', '#1a7f37', chrome.i18n.getMessage('saved', [name]));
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
