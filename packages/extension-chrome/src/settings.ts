/**
 * What: Reads and writes the extension's settings (the download subfolder,
 *   the TLP label printed on new captures, the opt-in for saving the screen
 *   view as MHTML, screenshot and web archive, and the time-stamp setting).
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

/** Storage key of the opt-in for MHTML and screenshot of the user's view. */
export const FULL_CAPTURE_KEY = 'fullCapture';

/**
 * What: Tells whether the user has switched on MHTML and screenshot.
 * Why: Both files contain the page as the user sees it, with names and
 *   account details; they are only made after an explicit double opt-in.
 * Security/quality: Only a stored object with enabled === true and a
 *   confirmation time counts; anything else means "off".
 */
export async function loadFullCapture(): Promise<boolean> {
  const stored = await chrome.storage.local.get(FULL_CAPTURE_KEY);
  const value = stored[FULL_CAPTURE_KEY] as { enabled?: unknown; confirmedAt?: unknown } | undefined;
  return value?.enabled === true && typeof value.confirmedAt === 'string';
}

/**
 * What: Switches the opt-in on or off.
 * Why: Called by the options page; switching on is only offered after the
 *   confirmation dialog.
 * Security/quality: Records when it was confirmed; switching off removes it.
 */
export async function saveFullCapture(enabled: boolean): Promise<void> {
  if (enabled) await chrome.storage.local.set({ [FULL_CAPTURE_KEY]: { enabled: true, confirmedAt: new Date().toISOString() } });
  else await chrome.storage.local.remove(FULL_CAPTURE_KEY);
}

/** Storage key of the time-stamp setting. */
export const TIMESTAMP_KEY = 'timestamp';

/**
 * What: Tells whether time-stamps are switched on and allowed.
 * Why: Both are needed: the user's choice and Chrome's host permission for
 *   the authorities. If the permission was taken back in Chrome's own
 *   settings, no request is tried.
 * Security/quality: Defaults to off.
 */
export async function loadTimestamp(origins: string[]): Promise<boolean> {
  const stored = await chrome.storage.local.get(TIMESTAMP_KEY);
  if (stored[TIMESTAMP_KEY] !== true) return false;
  return chrome.permissions.contains({ origins });
}

/**
 * What: Stores the time-stamp setting.
 * Why: Called by the options page after Chrome's permission answer.
 * Security/quality: Plain boolean.
 */
export async function saveTimestamp(enabled: boolean): Promise<void> {
  await chrome.storage.local.set({ [TIMESTAMP_KEY]: enabled });
}
