/**
 * What: Helpers for handing bytes to Chrome's download manager and learning
 *   the final file name.
 * Why: Chrome decides the final name ("name (1).pdf" on a clash) only while
 *   downloading; the evidence record must name the real file.
 * Security/quality: Files are passed as data URLs built here, never fetched
 *   from the page. Waiting ends on completion, interruption or a time limit.
 */

/**
 * What: Builds a base64 data URL from bytes.
 * Why: A service worker cannot create blob URLs; data URLs work with the
 *   download manager.
 * Security/quality: Encodes in chunks to avoid call-stack limits on large
 *   PDFs; the MIME type is fixed by the caller.
 */
export function dataUrl(mime: string, bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return `data:${mime};base64,${btoa(binary)}`;
}

/**
 * What: Returns the last part of a path, for "/" and "\" separators.
 * Why: The download manager reports full paths; the record stores names only.
 * Security/quality: Pure string handling.
 */
export function baseName(path: string): string {
  return path.split(/[/\\]/u).pop() ?? path;
}

/**
 * What: Waits until a download has finished and returns its full path.
 * Why: Only then is the final file name certain.
 * Security/quality: Rejects on interruption or after `timeoutMs`; the
 *   listener is always removed.
 */
export function waitForDownload(id: number, timeoutMs = 60_000): Promise<string> {
  return new Promise((resolve, reject) => {
    const finish = (error?: Error, path?: string) => {
      chrome.downloads.onChanged.removeListener(listener);
      clearTimeout(timer);
      if (error !== undefined) reject(error);
      else resolve(path ?? '');
    };
    const check = async () => {
      const [item] = await chrome.downloads.search({ id });
      if (item?.state === 'complete') finish(undefined, item.filename);
      else if (item?.state === 'interrupted') finish(new Error(item.error ?? 'download interrupted'));
    };
    const listener = (delta: chrome.downloads.DownloadDelta) => {
      if (delta.id === id && delta.state !== undefined) void check();
    };
    const timer = setTimeout(() => finish(new Error('download timed out')), timeoutMs);
    chrome.downloads.onChanged.addListener(listener);
    void check();
  });
}
