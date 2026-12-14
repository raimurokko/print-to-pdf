/**
 * What: Legal framework profiles ("gdpr", "uk-gdpr", "ch-dsg", "lgpd",
 *   "popia", own profiles starting with "x-", and "none"): reading and
 *   checking a profile file, telling whether its review date is too old,
 *   and the fixed notice every output about a profile must show.
 * Why: People using this tool work under many different laws, or under
 *   none they can rely on. No law is assumed: a profile is chosen on
 *   purpose, all profiles rank equally, "none" included, and no profile is
 *   the default. A profile only suggests filter settings and shows hints.
 *   Laws change and no one can follow all of them, so each profile is a
 *   data file with its source, the date it was last checked, who keeps it,
 *   and how often it should be checked; the tool states that date and warns
 *   when it is old.
 * Security/quality: A profile is untrusted input (people can add their own):
 *   every field is checked, texts are cleaned and capped, unknown fields are
 *   refused, and source addresses must be https. A profile can never switch
 *   anything on by itself, only suggest filter settings that the person sees
 *   and confirms. Nothing here is legal advice, and the notice says so.
 *   Pure functions; the caller reads the files.
 */
import type { PersonalDataAction, PersonalDataKind } from './personaldata.ts';
import { PERSONAL_DATA_ACTIONS, PERSONAL_DATA_KINDS } from './personaldata.ts';
import { cleanText } from './text.ts';

export const LEGAL_FRAMEWORK_SCHEMA = 'print-to-pdf/legal-framework';
export const LEGAL_FRAMEWORK_SCHEMA_VERSION = 1;

/** Identifier of the built-in "no legal framework" choice. */
export const NO_LEGAL_FRAMEWORK = 'none';

/** Profiles shipped with the tool (files in legal-frameworks/). */
export const BUNDLED_LEGAL_FRAMEWORKS = ['gdpr', 'uk-gdpr', 'ch-dsg', 'lgpd', 'popia'] as const;

/** A text in English and German. */
export interface TwoLanguageText {
  readonly en: string;
  readonly de: string;
}

/** An official source of a profile. */
export interface LegalSource {
  readonly title: string;
  readonly url: string;
  /**
   * True if the site refuses programs (connection reset, empty answer) but
   * shows the text in a browser. The upkeep check then reports a failed
   * request as a reminder to open the address in a browser, not as a fault.
   */
  readonly browserOnly?: boolean;
}

/**
 * How far the last check went: "confirmed" (sources read and hints matched
 *   against them), "partly" (some sources could not be read; see note),
 *   "unchecked" (not checked against the sources).
 */
export type LegalCheckStatus = 'confirmed' | 'partly' | 'unchecked';

/** A legal framework profile. */
export interface LegalFramework {
  readonly schema: typeof LEGAL_FRAMEWORK_SCHEMA;
  readonly schemaVersion: typeof LEGAL_FRAMEWORK_SCHEMA_VERSION;
  /** Short name: a bundled one, or an own one starting with "x-". */
  readonly id: string;
  readonly name: TwoLanguageText;
  /** Where the framework applies, in words. */
  readonly jurisdiction: TwoLanguageText;
  readonly sources: readonly LegalSource[];
  /** Date (YYYY-MM-DD) the profile was last checked against its sources. */
  readonly checkedAt: string;
  readonly checkStatus: LegalCheckStatus;
  /** What was or was not checked, if not everything. */
  readonly checkNote?: TwoLanguageText;
  /** Check again after this many days. */
  readonly checkEveryDays: number;
  /** Who keeps the profile ("print-to-pdf" for bundled ones). */
  readonly maintainer: string;
  /** Suggested filter settings; the person sees and confirms them. */
  readonly suggests?: Readonly<Partial<Record<PersonalDataKind, PersonalDataAction>>>;
  /** Hints shown before an export. */
  readonly hints: readonly TwoLanguageText[];
}

/** Profile identifiers: lower case words with hyphens; own ones start with "x-". */
const ID = /^[a-z][a-z0-9]*(?:-[a-z0-9]+){0,4}$/u;
const DATE = /^\d{4}-\d{2}-\d{2}$/u;
const MAX_TEXT = 600;
const MAX_HINTS = 20;
const MAX_SOURCES = 10;
const FIELDS = new Set(['schema', 'schemaVersion', 'id', 'name', 'jurisdiction', 'sources', 'checkedAt', 'checkStatus', 'checkNote', 'checkEveryDays', 'maintainer', 'suggests', 'hints']);

/** Error with a short reason, for messages to the person. */
export class LegalFrameworkError extends Error {}

/**
 * What: Checks and cleans one text field.
 * Why: Profile texts are shown to people; control and bidi characters
 *   could hide or reorder words.
 * Security/quality: Cleaned, capped; empty is refused.
 */
function text(value: unknown, field: string): string {
  if (typeof value !== 'string') throw new LegalFrameworkError(`${field} must be text`);
  const clean = cleanText(value).trim();
  if (clean === '' || clean.length > MAX_TEXT) throw new LegalFrameworkError(`${field} must be 1 to ${MAX_TEXT} characters`);
  return clean;
}

/** Checks a text in both languages. */
function twoLanguages(value: unknown, field: string): TwoLanguageText {
  if (typeof value !== 'object' || value === null) throw new LegalFrameworkError(`${field} needs "en" and "de"`);
  const v = value as Record<string, unknown>;
  if (Object.keys(v).some((k) => k !== 'en' && k !== 'de')) throw new LegalFrameworkError(`${field} has unknown languages`);
  return Object.freeze({ en: text(v['en'], `${field}.en`), de: text(v['de'], `${field}.de`) });
}

/** Checks a calendar date in YYYY-MM-DD form. */
function date(value: unknown, field: string): string {
  if (typeof value !== 'string' || !DATE.test(value) || Number.isNaN(Date.parse(`${value}T00:00:00Z`))) throw new LegalFrameworkError(`${field} must be a date YYYY-MM-DD`);
  return value;
}

/**
 * What: Reads and checks a profile from parsed JSON.
 * Why: Bundled and own profiles go through the same checks.
 * Security/quality: Own profiles must start with "x-", so they can never
 *   pose as a bundled one; bundled names are accepted only with
 *   `bundled: true`. Unknown fields, non-https sources and impossible
 *   intervals are refused. The result is frozen.
 */
export function parseLegalFramework(json: unknown, options: { readonly bundled?: boolean } = {}): LegalFramework {
  if (typeof json !== 'object' || json === null || Array.isArray(json)) throw new LegalFrameworkError('profile must be a JSON object');
  const v = json as Record<string, unknown>;
  const unknown = Object.keys(v).filter((k) => !FIELDS.has(k));
  if (unknown.length > 0) throw new LegalFrameworkError(`unknown fields: ${unknown.join(', ')}`);
  if (v['schema'] !== LEGAL_FRAMEWORK_SCHEMA || v['schemaVersion'] !== LEGAL_FRAMEWORK_SCHEMA_VERSION) throw new LegalFrameworkError('not a legal framework profile of version 1');
  const id = v['id'];
  if (typeof id !== 'string' || !ID.test(id) || id === NO_LEGAL_FRAMEWORK) throw new LegalFrameworkError('id must be a short lower-case name');
  const bundled = (BUNDLED_LEGAL_FRAMEWORKS as readonly string[]).includes(id);
  if (options.bundled === true ? !bundled : !id.startsWith('x-')) throw new LegalFrameworkError('own profiles need an id starting with "x-"');
  const sources = v['sources'];
  if (!Array.isArray(sources) || sources.length === 0 || sources.length > MAX_SOURCES) throw new LegalFrameworkError(`sources must list 1 to ${MAX_SOURCES} official texts`);
  const checkedSources = sources.map((s, i) => {
    const src = s as Record<string, unknown>;
    if (typeof s !== 'object' || s === null || Object.keys(src).some((k) => k !== 'title' && k !== 'url' && k !== 'browserOnly')) throw new LegalFrameworkError(`sources[${i}] needs title and url`);
    if (src['browserOnly'] !== undefined && typeof src['browserOnly'] !== 'boolean') throw new LegalFrameworkError(`sources[${i}].browserOnly must be true or false`);
    const url = text(src['url'], `sources[${i}].url`);
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new LegalFrameworkError(`sources[${i}].url is not an address`);
    }
    if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '') throw new LegalFrameworkError(`sources[${i}].url must be https`);
    return Object.freeze({ title: text(src['title'], `sources[${i}].title`), url: parsed.href, ...(src['browserOnly'] === true ? { browserOnly: true } : {}) });
  });
  const status = v['checkStatus'];
  if (status !== 'confirmed' && status !== 'partly' && status !== 'unchecked') throw new LegalFrameworkError('checkStatus must be confirmed, partly or unchecked');
  if (status !== 'confirmed' && v['checkNote'] === undefined) throw new LegalFrameworkError('checkNote must say what was not checked');
  const every = v['checkEveryDays'];
  if (typeof every !== 'number' || !Number.isInteger(every) || every < 1 || every > 3660) throw new LegalFrameworkError('checkEveryDays must be 1 to 3660');
  const hints = v['hints'];
  if (!Array.isArray(hints) || hints.length > MAX_HINTS) throw new LegalFrameworkError(`hints must be a list of at most ${MAX_HINTS}`);
  let suggests: Partial<Record<PersonalDataKind, PersonalDataAction>> | undefined;
  if (v['suggests'] !== undefined) {
    const s = v['suggests'];
    if (typeof s !== 'object' || s === null || Array.isArray(s)) throw new LegalFrameworkError('suggests must be an object');
    suggests = {};
    for (const [kind, action] of Object.entries(s as Record<string, unknown>)) {
      if (!(PERSONAL_DATA_KINDS as readonly string[]).includes(kind) || !(PERSONAL_DATA_ACTIONS as readonly unknown[]).includes(action)) throw new LegalFrameworkError(`suggests.${kind} is not a known kind and action`);
      suggests[kind as PersonalDataKind] = action as PersonalDataAction;
    }
    Object.freeze(suggests);
  }
  return Object.freeze({
    schema: LEGAL_FRAMEWORK_SCHEMA,
    schemaVersion: LEGAL_FRAMEWORK_SCHEMA_VERSION,
    id,
    name: twoLanguages(v['name'], 'name'),
    jurisdiction: twoLanguages(v['jurisdiction'], 'jurisdiction'),
    sources: Object.freeze(checkedSources),
    checkedAt: date(v['checkedAt'], 'checkedAt'),
    checkStatus: status,
    ...(v['checkNote'] === undefined ? {} : { checkNote: twoLanguages(v['checkNote'], 'checkNote') }),
    checkEveryDays: every,
    maintainer: text(v['maintainer'], 'maintainer'),
    ...(suggests === undefined ? {} : { suggests }),
    hints: Object.freeze(hints.map((h, i) => twoLanguages(h, `hints[${i}]`))),
  });
}

/** How current a profile is. */
export interface LegalFrameworkAge {
  /** Days since the last check. */
  readonly days: number;
  /** True if the check is older than the profile's own interval. */
  readonly stale: boolean;
}

/**
 * What: Tells how old the last check of a profile is.
 * Why: Outputs must name the date and warn when it is old.
 * Security/quality: Pure; a check dated in the future counts as 0 days.
 */
export function legalFrameworkAge(profile: Pick<LegalFramework, 'checkedAt' | 'checkEveryDays'>, now: Date): LegalFrameworkAge {
  const days = Math.max(0, Math.floor((now.getTime() - Date.parse(`${profile.checkedAt}T00:00:00Z`)) / 86_400_000));
  return Object.freeze({ days, stale: days > profile.checkEveryDays });
}

/**
 * What: The notice shown with every legal framework profile, in English
 *   and German, with the profile's check date and a warning if it is old
 *   or was not fully checked.
 * Why: People must not read a profile as legal advice or as up to date.
 *   With many laws in many places, not every rule can always be current.
 * Security/quality: Fixed wording; only the date, the age and the status
 *   are filled in. Plain language.
 */
export function legalFrameworkNotice(profile: LegalFramework, now: Date): TwoLanguageText {
  const age = legalFrameworkAge(profile, now);
  const en = [
    `Legal framework profile "${profile.id}" (${profile.name.en}), last checked ${profile.checkedAt} by ${profile.maintainer}.`,
    'This profile is a help, not legal advice. Laws change, and with many laws in many places not every rule can always be up to date. The law that applies where you work is what counts.',
  ];
  const de = [
    `Rechtsrahmen-Profil „${profile.id}“ (${profile.name.de}), zuletzt geprüft am ${profile.checkedAt} von ${profile.maintainer}.`,
    'Dieses Profil ist eine Hilfe, keine Rechtsberatung. Gesetze ändern sich, und bei vielen Gesetzen an vielen Orten kann nicht jede Regel immer aktuell sein. Maßgeblich ist das Recht, das dort gilt, wo Sie arbeiten.',
  ];
  if (age.stale) {
    en.push(`Warning: the last check is ${age.days} days old (planned: every ${profile.checkEveryDays} days). Check the sources yourself.`);
    de.push(`Warnung: Die letzte Prüfung ist ${age.days} Tage alt (geplant: alle ${profile.checkEveryDays} Tage). Prüfen Sie die Quellen selbst.`);
  }
  if (profile.checkStatus !== 'confirmed') {
    en.push(`Not fully checked: ${profile.checkNote?.en ?? ''}`.trim());
    de.push(`Nicht vollständig geprüft: ${profile.checkNote?.de ?? ''}`.trim());
  }
  return Object.freeze({ en: en.join(' '), de: de.join(' ') });
}

/**
 * What: Lists what needs a person's attention for one profile: a check
 *   older than planned, or a check that did not cover everything.
 * Why: Shared by the upkeep script (legal:check) and by any front end that
 *   wants to warn before an export.
 * Security/quality: Pure; reports, never changes the profile. Only a
 *   person who has read the sources may set a new check date.
 */
export function legalFrameworkProblems(profile: LegalFramework, now: Date): string[] {
  const problems: string[] = [];
  const age = legalFrameworkAge(profile, now);
  if (age.stale) problems.push(`last checked ${profile.checkedAt}, ${age.days} days ago (planned: every ${profile.checkEveryDays} days)`);
  if (profile.checkStatus !== 'confirmed') problems.push(`check status is "${profile.checkStatus}": ${profile.checkNote?.en ?? ''}`.trim());
  return problems;
}
