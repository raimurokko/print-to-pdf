/**
 * What: Saves the page as it looks on screen: as one MHTML file (page with
 *   its images and styles) and as a PNG image of the whole page.
 * Why: The PDF shows the print view. The screen view can differ (layout,
 *   images, boxes hidden in print), and MHTML keeps the page's own HTML for
 *   later checks. Both are made by the browser itself, so they show exactly
 *   what was loaded.
 * Security/quality: Uses only browser protocol commands; nothing is sent
 *   anywhere. The screenshot height is capped, so a page that claims to be
 *   endlessly long cannot exhaust memory; the cap is reported. Answers are
 *   type-checked before use.
 */

/** Sends one DevTools protocol command (same shape as in capture.ts). */
type Send = (method: string, params?: Record<string, unknown>) => Promise<unknown>;

/** Tallest screenshot taken, in CSS pixels. */
export const MAX_SCREENSHOT_HEIGHT = 20_000;
/** Largest MHTML kept, in bytes. */
export const MAX_MHTML_BYTES = 200 * 1024 * 1024;

/**
 * What: Decodes base64 text into bytes.
 * Why: The protocol returns images as base64.
 * Security/quality: Invalid input throws instead of yielding corrupt bytes.
 */
function base64ToBytes(data: string): Uint8Array {
  const binary = atob(data);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * What: Saves the page as MHTML.
 * Why: One file that holds the page's HTML and its resources.
 * Security/quality: Chrome writes MHTML as 7-bit text (quoted-printable and
 *   base64 parts), so the text maps to bytes one to one; anything outside
 *   that range is refused rather than silently changed.
 */
export async function captureMhtml(send: Send): Promise<Uint8Array> {
  const answer = (await send('Page.captureSnapshot', { format: 'mhtml' })) as { data?: unknown };
  if (typeof answer?.data !== 'string' || answer.data === '') throw new Error('The browser returned no MHTML');
  if (answer.data.length > MAX_MHTML_BYTES) throw new Error('The page is too large for MHTML');
  const bytes = new Uint8Array(answer.data.length);
  for (let i = 0; i < answer.data.length; i += 1) {
    const code = answer.data.charCodeAt(i);
    if (code > 0xff) throw new Error('Unexpected characters in MHTML');
    bytes[i] = code;
  }
  return bytes;
}

/**
 * What: Takes a PNG screenshot of the whole page in screen view.
 * Why: Shows the page as a reader saw it on screen.
 * Security/quality: The height is capped (see MAX_SCREENSHOT_HEIGHT); the
 *   result says whether the image was cut.
 */
export async function captureFullScreenshot(send: Send): Promise<{ png: Uint8Array; cut: boolean }> {
  const metrics = (await send('Page.getLayoutMetrics')) as { cssContentSize?: { width?: unknown; height?: unknown } };
  const width = Number(metrics?.cssContentSize?.width);
  const height = Number(metrics?.cssContentSize?.height);
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) throw new Error('Page size unknown');
  const cut = height > MAX_SCREENSHOT_HEIGHT;
  const answer = (await send('Page.captureScreenshot', {
    format: 'png',
    captureBeyondViewport: true,
    clip: { x: 0, y: 0, width: Math.ceil(Math.min(width, 4000)), height: Math.ceil(Math.min(height, MAX_SCREENSHOT_HEIGHT)), scale: 1 },
  })) as { data?: unknown };
  if (typeof answer?.data !== 'string' || answer.data === '') throw new Error('The browser returned no screenshot');
  return { png: base64ToBytes(answer.data), cut };
}
