/**
 * What: Selectors of a case (terms and identifiers that matter to it) and the
 *   rules that turn search input and selectors into full-text queries.
 * Why: Investigators keep lists of names, places, domains or CVE numbers per
 *   case and want every capture that mentions one of them marked, in the
 *   search and in the case report. One set of rules for both keeps a hit in
 *   the search and a hit in the report the same thing.
 * Security/quality: Pure functions, no file or network access. User input
 *   never reaches the query language of the search engine as syntax: every
 *   word or phrase becomes a quoted string with its quotes doubled, so input
 *   such as `a OR b`, `col:x` or `NEAR(…)` is searched for as text and cannot
 *   change the query. Values are length-limited and must not contain control
 *   characters; the selectors file is checked field by field before use.
 */
import { defang, findIdentifiers, type Identifiers } from './identifiers.ts';

/** Format name and version of selectors.json. */
export const SELECTORS_SCHEMA = 'print-to-pdf/case-selectors';
export const SELECTORS_SCHEMA_VERSION = 1;
/** Fixed file name inside a case folder. */
export const SELECTORS_FILE = 'selectors.json';
/**
 * Start and end of a marked hit in titles and snippets. Private-use
 * characters, removed from page text before indexing, so a page cannot
 * fake a marker.
 */
export const MARK_START = '\uE000';
export const MARK_END = '\uE001';

/** Kinds of selector; everything that is not a known identifier is a term. */
export type SelectorKind = 'term' | 'cve' | 'cwe' | 'attack' | 'hash' | 'ip' | 'domain';
export const SELECTOR_KINDS: readonly SelectorKind[] = ['term', 'cve', 'cwe', 'attack', 'hash', 'ip', 'domain'];

/** One selector. */
export interface Selector {
  /** The value as searched for: identifiers in a fixed form (refanged, case fixed). */
  readonly value: string;
  readonly kind: SelectorKind;
  /** When it was added (ISO 8601 with offset). */
  readonly addedAt: string;
}

/** Contents of selectors.json. */
export interface SelectorsFile {
  readonly schema: typeof SELECTORS_SCHEMA;
  readonly schemaVersion: typeof SELECTORS_SCHEMA_VERSION;
  readonly caseId: string;
  readonly selectors: readonly Selector[];
}

/** Longest selector value (characters). */
export const MAX_SELECTOR_LENGTH = 200;
/** Most selectors per case. */
export const MAX_SELECTORS = 1000;
/** Longest search input (characters) and most words in it. */
export const MAX_QUERY_LENGTH = 500;
export const MAX_QUERY_TERMS = 32;

/** Why a selector or a query was refused. */
export class SelectorError extends Error {
  readonly reason: 'empty' | 'too-long' | 'control' | 'too-many' | 'bad-file';
  constructor(reason: SelectorError['reason'], message: string) {
    super(message);
    this.name = 'SelectorError';
    this.reason = reason;
  }
}

/** Control, bidi and zero-width characters (never allowed in a value). */
const FORBIDDEN = /[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]/u;

/**
 * What: Undoes the usual defanging ("evil[.]com", "hxxp://", "1.2.3[.]4").
 * Why: People paste indicators in either form; both must mean the same.
 * Security/quality: Only used to normalise values; output is plain text.
 */
function refang(text: string): string {
  return text.replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/giu, '.').replace(/\bhxxp(s?):\/\//giu, 'http$1://').replace(/\[:\]/gu, ':');
}

/**
 * What: Cleans one value: NFC, trimmed, inner whitespace collapsed.
 * Why: The same word typed twice must be the same selector.
 * Security/quality: Refuses empty, over-long and control-character input,
 *   and values without any letter or digit (they would match nothing).
 */
function cleanValue(raw: string): string {
  if (FORBIDDEN.test(raw)) throw new SelectorError('control', raw.slice(0, 40));
  const value = raw.normalize('NFC').replace(/\s+/gu, ' ').trim();
  if (value === '' || !/[\p{L}\p{N}]/u.test(value)) throw new SelectorError('empty', raw.slice(0, 40));
  if (value.length > MAX_SELECTOR_LENGTH) throw new SelectorError('too-long', value.slice(0, 40));
  return value;
}

/**
 * What: Tells which kind a value is and gives its fixed form.
 * Why: An identifier ("CVE-2024-3094", "evil[.]example") is shown and
 *   counted as such; anything else is a term. The fixed form makes "evil.com"
 *   and "EVIL[.]com" one selector.
 * Security/quality: Uses the same rules as the capture (findIdentifiers);
 *   a value is an identifier only if the whole value is exactly one.
 */
export function classifySelector(raw: string): { value: string; kind: SelectorKind } {
  const value = cleanValue(raw);
  const bare = value.replace(/^(?:https?|hxxps?):\/\//iu, '').replace(/\/$/u, '');
  const plain = refang(bare);
  if (!/\s/u.test(plain) && !plain.endsWith('*')) {
    // The capture's own rules, on the value as given: they accept defanged
    // domains ("evil[.]example") with any ending, plain ones only with a
    // common ending.
    const found: Identifiers = findIdentifiers(bare);
    const only = (list: readonly string[] | undefined, kind: SelectorKind, fixed: (v: string) => string): { value: string; kind: SelectorKind } | undefined => {
      if (list === undefined || list.length !== 1) return undefined;
      const one = refang(list[0] as string);
      return one.toLowerCase() === plain.toLowerCase() ? { value: fixed(one), kind } : undefined;
    };
    const hit =
      only(found.cve, 'cve', (v) => v.toUpperCase()) ??
      only(found.cwe, 'cwe', (v) => v.toUpperCase()) ??
      only(found.attack, 'attack', (v) => v.toUpperCase()) ??
      only(found.hashes, 'hash', (v) => v.toLowerCase()) ??
      only(found.ips, 'ip', (v) => v.toLowerCase()) ??
      only(found.domains, 'domain', (v) => v.toLowerCase());
    if (hit !== undefined) return hit;
  }
  return { value, kind: 'term' };
}

/**
 * What: Shows a selector value safely: domains and IP addresses defanged.
 * Why: The report and the terminal must not turn indicators into working
 *   links that a reader (or a mail program) might follow.
 * Security/quality: Pure helper.
 */
export function displaySelector(selector: Pick<Selector, 'value' | 'kind'>): string {
  return selector.kind === 'domain' || selector.kind === 'ip' ? defang(selector.value) : selector.value;
}

/**
 * What: Key under which two selectors count as the same.
 * Why: Matching ignores the kind and the defanging, so "evil.example" (a
 *   term, as the ending is not a common one) and "evil[.]example" (a
 *   domain) would find exactly the same captures and must not both be kept.
 * Security/quality: Pure helper.
 */
function sameKey(value: string): string {
  return refang(value).toLowerCase();
}

/**
 * What: Adds values to a selector list, skipping ones already there.
 * Why: "case selectors add" may be run again with overlapping lists.
 * Security/quality: Each value is checked and classified; the list limit
 *   is enforced; existing entries keep their original time.
 */
export function addSelectors(list: readonly Selector[], values: readonly string[], at: string): { selectors: Selector[]; added: Selector[] } {
  const out = [...list];
  const added: Selector[] = [];
  for (const raw of values) {
    const { value, kind } = classifySelector(raw);
    if (out.some((s) => sameKey(s.value) === sameKey(value))) continue;
    if (out.length >= MAX_SELECTORS) throw new SelectorError('too-many', String(MAX_SELECTORS));
    const s: Selector = { value, kind, addedAt: at };
    out.push(s);
    added.push(s);
  }
  return { selectors: out, added };
}

/**
 * What: Removes values from a selector list.
 * Why: Selectors change as a case develops.
 * Security/quality: Values are matched in their fixed form, so "evil[.]com"
 *   removes "evil.com"; unknown values are reported, not ignored silently.
 */
export function removeSelectors(list: readonly Selector[], values: readonly string[]): { selectors: Selector[]; removed: Selector[]; unknown: string[] } {
  let out = [...list];
  const removed: Selector[] = [];
  const unknown: string[] = [];
  for (const raw of values) {
    const { value } = classifySelector(raw);
    const hit = out.find((s) => sameKey(s.value) === sameKey(value));
    if (hit === undefined) unknown.push(value);
    else {
      removed.push(hit);
      out = out.filter((s) => s !== hit);
    }
  }
  return { selectors: out, removed, unknown };
}

/**
 * What: Reads and checks selectors.json.
 * Why: The file lies in a folder others may have touched; it is used only
 *   if every field is as expected and it belongs to this case.
 * Security/quality: Refuses a file of another case, unknown kinds, bad
 *   values and too many entries.
 */
export function parseSelectorsFile(text: string, caseId: string): SelectorsFile {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new SelectorError('bad-file', 'not JSON');
  }
  const d = data as Partial<SelectorsFile> | null;
  if (d === null || typeof d !== 'object' || d.schema !== SELECTORS_SCHEMA || d.schemaVersion !== SELECTORS_SCHEMA_VERSION) throw new SelectorError('bad-file', 'schema');
  if (d.caseId !== caseId) throw new SelectorError('bad-file', 'other case');
  if (!Array.isArray(d.selectors) || d.selectors.length > MAX_SELECTORS) throw new SelectorError('bad-file', 'selectors');
  const selectors = d.selectors.map((s: Partial<Selector>) => {
    if (typeof s !== 'object' || s === null || typeof s.value !== 'string' || typeof s.addedAt !== 'string' || !SELECTOR_KINDS.includes(s.kind as SelectorKind)) throw new SelectorError('bad-file', 'entry');
    if (cleanValue(s.value) !== s.value) throw new SelectorError('bad-file', 'value');
    return { value: s.value, kind: s.kind as SelectorKind, addedAt: s.addedAt };
  });
  return { schema: SELECTORS_SCHEMA, schemaVersion: SELECTORS_SCHEMA_VERSION, caseId, selectors };
}

/** Serialises selectors.json (pretty, final newline). */
export function selectorsToJson(file: SelectorsFile): string {
  return `${JSON.stringify(file, null, 2)}\n`;
}

/** One part of a search: a word or a quoted phrase, optionally a prefix. */
export interface QueryTerm {
  readonly text: string;
  readonly prefix: boolean;
}

/**
 * What: Splits search input into words and "quoted phrases"; a word ending
 *   in "*" matches as a prefix.
 * Why: Plain, predictable rules that need no knowledge of a query language:
 *   all parts must occur (AND).
 * Security/quality: Length and number of parts are limited; parts without
 *   a letter or digit are dropped (they would match nothing).
 */
export function parseSearchQuery(input: string): QueryTerm[] {
  if (FORBIDDEN.test(input)) throw new SelectorError('control', input.slice(0, 40));
  if (input.length > MAX_QUERY_LENGTH) throw new SelectorError('too-long', input.slice(0, 40));
  const terms: QueryTerm[] = [];
  for (const m of input.normalize('NFC').matchAll(/"([^"]*)"|(\S+)/gu)) {
    const phrase = m[1];
    let text = refang((phrase ?? m[2] ?? '').trim());
    const prefix = phrase === undefined && text.endsWith('*');
    if (prefix) text = text.replace(/\*+$/u, '');
    if (!/[\p{L}\p{N}]/u.test(text)) continue;
    terms.push({ text, prefix });
  }
  if (terms.length === 0) throw new SelectorError('empty', input.slice(0, 40));
  if (terms.length > MAX_QUERY_TERMS) throw new SelectorError('too-many', String(MAX_QUERY_TERMS));
  return terms;
}

/**
 * What: Quotes one text as a full-text phrase.
 * Why: Inside double quotes the query language treats everything as text;
 *   a double quote inside is written twice.
 * Security/quality: The only way user text enters a query.
 */
export function ftsPhrase(text: string): string {
  return `"${text.replace(/"/gu, '""')}"`;
}

/**
 * What: Builds the full-text query for search input: all parts must match.
 * Why: See parseSearchQuery.
 * Security/quality: Built only from quoted phrases and the prefix star.
 */
export function ftsQuery(terms: readonly QueryTerm[]): string {
  return terms.map((t) => `${ftsPhrase(t.text)}${t.prefix ? '*' : ''}`).join(' ');
}

/**
 * What: Builds the full-text query of one selector.
 * Why: A selector matches where its words occur in this order, in any
 *   indexed field (title, address, text, identifiers). A term ending in "*"
 *   also matches longer words ("Straßensperr*" finds "Straßensperren").
 * Security/quality: One quoted phrase plus at most the prefix star; see
 *   ftsPhrase.
 */
export function selectorQuery(selector: Pick<Selector, 'value' | 'kind'>): string {
  const prefix = selector.kind === 'term' && selector.value.endsWith('*');
  return `${ftsPhrase(refang(prefix ? selector.value.replace(/\*+$/u, '') : selector.value))}${prefix ? '*' : ''}`;
}
