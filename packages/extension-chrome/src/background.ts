/**
 * What: Service worker of the Chrome extension. A click on the toolbar button
 *   saves the open tab as an evidence PDF plus JSON record in the downloads
 *   folder.
 * Why: In the user's own browser, pages show the content the user is signed
 *   in to and has already dismissed cookie banners for; a headless browser
 *   cannot do that.
 * Security/quality: Uses the debugger permission only for the clicked tab and
 *   only for the time of one capture; it detaches in every case, which also
 *   removes Chrome's yellow "debugging" bar. No data leaves the computer.
 */
import {
  capturePage, evidenceForCapture, evidenceToJson, localeFromTag, sidecarFilename, type CdpSend,
} from '@print-to-pdf/core';
import { baseName, dataUrl, waitForDownload } from './downloads.ts';
import { downloadPath, loadSubfolder } from './settings.ts';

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
 * What: Saves one tab: attach, capture, detach, download PDF, then download
 *   the JSON record naming the PDF's final file name.
 * Why: Order matters: the record can only name the PDF once Chrome has
 *   settled its name.
 * Security/quality: Files go to the chosen subfolder inside Downloads,
 *   which is cleaned again before use. Detaches in a finally block. Pages that are not http or
 *   https are refused by the shared capture code before anything is printed.
 */
export async function captureTab(tabId: number): Promise<string> {
  const locale = localeFromTag(chrome.i18n.getUILanguage());
  const target: chrome.debugger.Debuggee = { tabId };
  try {
    await chrome.debugger.attach(target, PROTOCOL_VERSION);
  } catch {
    throw new Error(chrome.i18n.getMessage('errorAttach'));
  }
  let capture;
  try {
    const send: CdpSend = (method, params) => chrome.debugger.sendCommand(target, method, params);
    capture = await capturePage(send, { locale });
  } catch (error) {
    if (error instanceof TypeError) throw new Error(chrome.i18n.getMessage('errorNotWeb'));
    throw error;
  } finally {
    await chrome.debugger.detach(target).catch(() => undefined);
  }

  const subfolder = await loadSubfolder();
  const pdfId = await chrome.downloads.download({
    url: dataUrl('application/pdf', capture.pdf),
    filename: downloadPath(subfolder, capture.suggestedName),
    conflictAction: 'uniquify',
    saveAs: false,
  });
  const pdfName = baseName(await waitForDownload(pdfId));
  const json = new TextEncoder().encode(evidenceToJson(evidenceForCapture(capture, pdfName, 'extension', { mode: 'browser' })));
  const jsonId = await chrome.downloads.download({
    url: dataUrl('application/json', json),
    filename: downloadPath(subfolder, sidecarFilename(pdfName)),
    conflictAction: 'uniquify',
    saveAs: false,
  });
  await waitForDownload(jsonId);
  return pdfName;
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
}

chrome.action.onClicked.addListener((tab) => {
  void onClick(tab);
});
