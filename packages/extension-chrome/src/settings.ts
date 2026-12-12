/**
 * What: Reads and writes the extension's settings (the download subfolder
 *   and the TLP label printed on new captures).
 * Why: The options page and the service worker share one storage key and one
 *   cleaning rule.
 * Security/quality: Stored in chrome.storage.local only (never synced to an
 *   account). Every value is cleaned on read and on write, so a tampered or
 *   outdated value can never point outside the Downloads folder.
 */
import { DEFAULT_TLP, parseTlp, sanitizeSubfolder, type TlpLabel } from '@print-to-pdf/core';

/** Storage key of the subfolder setting. */
const SUBFOLDER_KEY = 'subfolder';
/** Storage key of the TLP setting. */
export const TLP_KEY = 'tlp';

/**
 * What: Returns the stored TLP label, or TLP:CLEAR.
 * Why: Used before every capture and for the toolbar tooltip.
 * Security/quality: Only one of the five known labels can come back; any
 *   other stored value falls back to the default.
 */
export async function loadTlp(): Promise<TlpLabel> {
  const stored = await chrome.storage.local.get(TLP_KEY);
  const value: unknown = stored[TLP_KEY];
  return (typeof value === 'string' ? parseTlp(value) : undefined) ?? DEFAULT_TLP;
}

/**
 * What: Stores a TLP label and returns what was stored.
 * Why: Called by the options page.
 * Security/quality: Unknown values are replaced by the default before
 *   storing.
 */
export async function saveTlp(value: string): Promise<TlpLabel> {
  const label = parseTlp(value) ?? DEFAULT_TLP;
  await chrome.storage.local.set({ [TLP_KEY]: label });
  return label;
}

/**
 * What: Returns the cleaned subfolder, or "" for none.
 * Why: Used before every download.
 * Security/quality: Non-string values are ignored.
 */
export async function loadSubfolder(): Promise<string> {
  const stored = await chrome.storage.local.get(SUBFOLDER_KEY);
  const value: unknown = stored[SUBFOLDER_KEY];
  return typeof value === 'string' ? sanitizeSubfolder(value) : '';
}

/**
 * What: Cleans and stores the subfolder; returns the stored value.
 * Why: The user sees the cleaned form, so there are no surprises later.
 * Security/quality: Only the cleaned path is stored.
 */
export async function saveSubfolder(value: string): Promise<string> {
  const cleaned = sanitizeSubfolder(value);
  await chrome.storage.local.set({ [SUBFOLDER_KEY]: cleaned });
  return cleaned;
}

/**
 * What: Joins subfolder and file name into a download path.
 * Why: chrome.downloads takes a path relative to the Downloads folder.
 * Security/quality: Both parts are already cleaned; "/" is the separator the
 *   download API expects on every platform.
 */
export function downloadPath(subfolder: string, fileName: string): string {
  return subfolder === '' ? fileName : `${subfolder}/${fileName}`;
}
