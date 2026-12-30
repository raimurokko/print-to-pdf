/**
 * Keeps text from a case from steering the terminal.
 *
 * What: Replaces control characters in values, and wraps the messages of the
 *   tool so that every value put into one of them goes through that.
 * Why: Names, notes and identifiers in a case come from whoever wrote it.
 *   With control characters they could erase a warning and write "OK" in its
 *   place.
 * Security/quality: Works on the values, not on finished texts: those have
 *   line breaks of their own. As every message is wrapped, no command can
 *   forget it. JSON output keeps the values as they are, because programs
 *   compare them; there the control characters are data.
 */

/**
 * What: A value as it may be shown.
 * Why: See the module comment.
 * Security/quality: Control characters could rewrite the terminal, and marks
 *   that turn the writing direction could disguise a name; each becomes "?".
 *   Letters of every script, accents and joined emoji stay as they are.
 */
export function shown(text: string): string {
  return text.replace(/[\p{Cc}\u200e\u200f\u2028-\u202e\u2066-\u2069]/gu, '?');
}

/**
 * What: The same for every text inside a value, also in lists, sets, maps and
 *   objects.
 * Why: Some messages take a whole finding instead of single texts.
 * Security/quality: Gives a copy; the value itself is not changed. If there
 *   is nothing to replace, the very same value comes back.
 */
function shownValue(value: unknown): unknown {
  if (typeof value === 'string') return shown(value);
  if (Array.isArray(value)) return same(value, value.map(shownValue), (a, i) => a[i]);
  if (value instanceof Set) return new Set([...value].map(shownValue));
  if (value instanceof Map) return new Map([...value].map(([k, v]) => [shownValue(k), shownValue(v)]));
  if (typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype) {
    const entries = Object.entries(value).map(([k, v]) => [k, shownValue(v)] as const);
    return entries.every(([k, v]) => v === (value as Record<string, unknown>)[k]) ? value : Object.fromEntries(entries);
  }
  return value;
}

/** Gives the old list if no entry changed. */
function same(old: readonly unknown[], now: readonly unknown[], at: (list: readonly unknown[], i: number) => unknown): readonly unknown[] {
  return now.every((v, i) => v === at(old, i)) ? old : now;
}

/** Wrapped messages, and the way back to the text with the values as they are. */
export interface ShownMessages<T extends object> {
  readonly messages: T;
  /** The text a wrapped message would have given without the replacing; any other text unchanged. */
  readonly original: (text: string) => string;
}

/**
 * What: The same messages, with every text handed to one of them made safe to
 *   show. Fixed texts stay as they are.
 * Why: See the module comment.
 * Security/quality: The text with the untouched values is kept only where it
 *   differs, for JSON output, and never leaves this run.
 */
export function shownMessages<T extends object>(messages: T): ShownMessages<T> {
  const originals = new Map<string, string>();
  const original = (text: string): string => originals.get(text) ?? text;
  const wrapped = Object.fromEntries(
    Object.entries(messages).map(([name, message]) => {
      if (typeof message !== 'function') return [name, message as unknown];
      const make = message as (...values: readonly unknown[]) => unknown;
      return [
        name,
        (...values: readonly unknown[]): unknown => {
          const safe = values.map(shownValue);
          const text = make(...safe);
          // A value may itself be such a text; then its original goes in.
          const given = values.map((v) => (typeof v === 'string' ? original(v) : v));
          if (typeof text === 'string' && safe.some((v, i) => v !== given[i])) originals.set(text, make(...given) as string);
          return text;
        },
      ];
    }),
  ) as T;
  return { messages: wrapped, original };
}
