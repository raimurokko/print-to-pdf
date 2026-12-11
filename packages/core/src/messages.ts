/**
 * What: User-facing texts in German and US English for everything the core
 *   module prints into a PDF.
 * Why: The tool is used in German and English; keeping all wording in one
 *   table makes both languages complete and easy to review.
 * Security/quality: Texts are constants. Anything taken from a web page is
 *   never placed here; it is escaped separately by the template module.
 */

/** Languages the tool supports. */
export type Locale = 'de' | 'en';

/** The set of texts each language must provide. */
export interface Messages {
  /** Label shown before the retrieval time in the header. */
  readonly retrieved: string;
  /** Word placed before the current page number in the footer. */
  readonly pagePrefix: string;
  /** Separator between current page and total pages in the footer. */
  readonly pageSeparator: string;
  /** Text used when a page has no title. */
  readonly untitled: string;
}

const MESSAGES: Readonly<Record<Locale, Messages>> = {
  de: { retrieved: 'Abgerufen', pagePrefix: 'Seite ', pageSeparator: '/', untitled: 'Ohne Titel' },
  en: { retrieved: 'Retrieved', pagePrefix: 'Page ', pageSeparator: ' of ', untitled: 'Untitled' },
};

/**
 * What: Returns the texts for a language.
 * Why: Callers should not index the table directly, so an unknown value from
 *   a command line or a browser setting cannot yield undefined texts.
 * Security/quality: Falls back to German for any value that is not a known
 *   locale, so templates are always complete.
 */
export function messagesFor(locale: Locale): Messages {
  return MESSAGES[locale] ?? MESSAGES.de;
}

/**
 * What: Picks a supported locale from a language tag such as "en-US".
 * Why: The CLI reads LANG and the extension reads the browser language; both
 *   come in different shapes.
 * Security/quality: Pure string check with a safe default; never throws.
 */
export function localeFromTag(tag: string | undefined): Locale {
  return typeof tag === 'string' && /^en(?:[-_.@]|$)/i.test(tag.trim()) ? 'en' : 'de';
}
