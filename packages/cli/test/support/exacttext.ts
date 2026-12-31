/**
 * What: Looks for a whole message in what a command said.
 * Why: What a user is told about lost, unread or doubled entries has to be
 *   right to the letter, but a message also holds paths, and sometimes the
 *   words of the operating system.
 * Security/quality: Pure; reads and writes nothing.
 */
import assert from 'node:assert/strict';

/**
 * What: A text on one line, with "/" in paths and without the marks that may
 *   stand around a command or a path.
 * Why: Line breaks and marks are a matter of looks, and Windows writes paths
 *   with a backslash.
 * Security/quality: Both sides of a comparison go through it, so nothing else
 *   can differ unseen.
 */
export const plainText = (text: string): string => text.replaceAll('\\', '/').replace(/[`'"‘’‚“”„]/gu, '').replace(/\s+/gu, ' ');

/**
 * What: How often a text holds a message; "<reason>" in it stands for words of
 *   the system that hold "code".
 * Why: These words differ between systems.
 * Security/quality: Everything else must be the same to the letter.
 */
export function timesExactly(text: string, code: string, message: string): number {
  const source = plainText(message).split('<reason>').map((part) => part.replace(/[\\^$.*+?()[\]{}|]/gu, '\\$&')).join(`[^()]*${code}[^()]*`);
  return [...plainText(text).matchAll(new RegExp(source, 'gu'))].length;
}

/**
 * What: Fails unless a text holds a message exactly once (see timesExactly).
 * Why: A message said twice reads like two findings.
 * Security/quality: See timesExactly.
 */
export function saysExactly(text: string, code: string, message: string): void {
  assert.equal(timesExactly(text, code, message), 1, `once: ${message}\n${text}`);
}
