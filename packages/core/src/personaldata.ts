/**
 * What: The personal-data filter for exports: six kinds of personal data
 *   (e-mail addresses, phone numbers, account identifiers, mentions of
 *   names, the pseudonym and persona of the person capturing, and secret
 *   values in addresses such as sign-in tokens), what to do with each (keep, redact or ask), how the setting is
 *   resolved from the user's choice, the protection level and a legal
 *   framework profile, and the functions that find and black out such data
 *   in text.
 * Why: Captured pages name people who have nothing to do with a case.
 *   Exports to other platforms copy those names and contacts further and
 *   make profiles easy. Protecting bystanders ("do no harm", safety of
 *   sources and colleagues) is a reason of its own that holds everywhere,
 *   so this filter is a switch of its own and does not depend on any law.
 *   Which law applies, if any, is for the person exporting to decide; a
 *   legal framework profile may only suggest settings.
 * Security/quality: Nothing is decided silently: without an explicit choice
 *   every kind stays "ask", and an export must not run while any kind is
 *   still "ask". Detection is by fixed, linear patterns (no nested
 *   quantifiers, capped input), so hostile text cannot make it slow. The
 *   patterns find likely data, not all data: names in running text cannot
 *   be found by rules, only names the caller lists. Pure functions; no I/O.
 */

import { redactUrlSecrets } from './webarchive.ts';

/** Kinds of personal data the filter handles. */
export const PERSONAL_DATA_KINDS = ['email', 'phone', 'identifiers', 'mentions', 'collector', 'url-secrets'] as const;
export type PersonalDataKind = (typeof PERSONAL_DATA_KINDS)[number];

/** What to do with one kind: keep it, black it out, or ask the person. */
export const PERSONAL_DATA_ACTIONS = ['keep', 'redact', 'ask'] as const;
export type PersonalDataAction = (typeof PERSONAL_DATA_ACTIONS)[number];

/** The filter setting: one action per kind. */
export type PersonalDataPolicy = Readonly<Record<PersonalDataKind, PersonalDataAction>>;

/** A setting with no "ask" left; only such a setting can be applied. */
export type DecidedPolicy = Readonly<Record<PersonalDataKind, 'keep' | 'redact'>>;

/** Where the action for one kind came from. */
export type PolicySource = 'user' | 'protection-level' | 'legal-framework' | 'none';

/** A resolved setting with the source of each action. */
export interface ResolvedPolicy {
  readonly policy: PersonalDataPolicy;
  readonly sources: Readonly<Record<PersonalDataKind, PolicySource>>;
}

/** Replacement texts, fixed so readers and programs can recognise them. */
export const REDACTED_MARKS: Readonly<Record<PersonalDataKind, string>> = Object.freeze({
  email: '[REDACTED-EMAIL]',
  phone: '[REDACTED-PHONE]',
  identifiers: '[REDACTED-ID]',
  mentions: '[REDACTED-NAME]',
  collector: '[REDACTED-COLLECTOR]',
  // Addresses stay readable; only secret values inside them are replaced
  // (see redactUrlSecrets), so this mark is the value they get.
  'url-secrets': 'REDACTED',
});

/** Most characters searched in one text. */
const MAX_INPUT = 2_000_000;

/**
 * What: Reads a filter setting as typed by a person: one action for all
 *   kinds ("redact"), or a list such as "email=redact,phone=keep".
 * Why: One short form for the common case, a precise form for experts.
 * Security/quality: Unknown kinds or actions give undefined, so the caller
 *   stops instead of guessing. Kinds not named in a list are left out of the
 *   result (they are resolved from other sources later).
 */
export function parsePersonalDataSetting(value: string): Partial<Record<PersonalDataKind, PersonalDataAction>> | undefined {
  const text = value.trim().toLowerCase();
  if ((PERSONAL_DATA_ACTIONS as readonly string[]).includes(text)) {
    return Object.fromEntries(PERSONAL_DATA_KINDS.map((kind) => [kind, text])) as Record<PersonalDataKind, PersonalDataAction>;
  }
  const out: Partial<Record<PersonalDataKind, PersonalDataAction>> = {};
  for (const part of text.split(',')) {
    const [kind, action, extra] = part.split('=').map((s) => s.trim());
    if (extra !== undefined || kind === undefined || action === undefined) return undefined;
    if (!(PERSONAL_DATA_KINDS as readonly string[]).includes(kind)) return undefined;
    if (!(PERSONAL_DATA_ACTIONS as readonly string[]).includes(action)) return undefined;
    out[kind as PersonalDataKind] = action as PersonalDataAction;
  }
  return out;
}

/**
 * What: Resolves the setting for every kind from three sources.
 * Why: Order: the person's own choice first; then the protection level,
 *   which presets with safety in mind (high risk: redact); then the
 *   suggestion of a chosen legal framework profile; else "ask". The level
 *   comes before the legal profile because a person facing a strong
 *   adversary must not lose a safety preset by picking a legal profile.
 * Security/quality: The result says where each action came from, so the
 *   export log can show that a choice was made and by whom.
 */
export function resolvePersonalDataPolicy(input: {
  readonly user?: Partial<Record<PersonalDataKind, PersonalDataAction>>;
  readonly level?: Partial<Record<PersonalDataKind, PersonalDataAction>>;
  readonly framework?: Partial<Record<PersonalDataKind, PersonalDataAction>>;
}): ResolvedPolicy {
  const policy = {} as Record<PersonalDataKind, PersonalDataAction>;
  const sources = {} as Record<PersonalDataKind, PolicySource>;
  for (const kind of PERSONAL_DATA_KINDS) {
    const user = input.user?.[kind];
    const level = input.level?.[kind];
    const framework = input.framework?.[kind];
    if (user !== undefined) [policy[kind], sources[kind]] = [user, 'user'];
    else if (level !== undefined) [policy[kind], sources[kind]] = [level, 'protection-level'];
    else if (framework !== undefined) [policy[kind], sources[kind]] = [framework, 'legal-framework'];
    else [policy[kind], sources[kind]] = ['ask', 'none'];
  }
  return Object.freeze({ policy: Object.freeze(policy), sources: Object.freeze(sources) });
}

/**
 * What: The kinds that still need an answer.
 * Why: An export must ask these before it writes anything.
 * Security/quality: Pure.
 */
export function openQuestions(policy: PersonalDataPolicy): PersonalDataKind[] {
  return PERSONAL_DATA_KINDS.filter((kind) => policy[kind] === 'ask');
}

/**
 * What: Returns the setting as a decided one, or throws if a kind is still
 *   "ask".
 * Why: Only a decided setting may be applied; the type then makes sure no
 *   export can skip the question.
 * Security/quality: Throws rather than treating "ask" as "keep".
 */
export function decidedPolicy(policy: PersonalDataPolicy): DecidedPolicy {
  const open = openQuestions(policy);
  if (open.length > 0) throw new TypeError(`personal data setting still open for: ${open.join(', ')}`);
  return policy as DecidedPolicy;
}

/** Web addresses in text; ends at white space, quotes and closing brackets. */
const WEB_URL = /\bhttps?:\/\/[^\s<>"'`)\]]{1,4000}/giu;

/** E-mail addresses (also "name@example.org" in mailto: links). */
const EMAIL = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}\b/gu;

/**
 * Phone numbers: international form ("+49 30 1234567", "0049 …") or a
 * national form that starts with 0 and has at least one separator
 * ("030 1234567", "(030) 123-4567"). Plain digit runs, dates and version
 * numbers are not matched; the digit count is checked afterwards.
 */
const PHONE = /(?<![\w+])(?:\+|00)\d{1,3}(?:[ \-./]?\(?\d{1,5}\)?){2,6}(?!\w)|(?<![\w+])\(?0\d{1,5}\)?[ \-/]\d{2,5}(?:[ \-/]?\d{2,5}){0,3}(?!\w)/gu;

/** Account handles such as "@name" (not part of an e-mail address). */
const HANDLE = /(?<![\w@.])@[A-Za-z0-9_](?:[A-Za-z0-9_.]{0,48}[A-Za-z0-9_])?(?![\w@])/gu;

/** One finding in a text. */
export interface PersonalDataFinding {
  readonly kind: PersonalDataKind;
  readonly index: number;
  readonly length: number;
  /** For url-secrets: the address with its secret values replaced. */
  readonly replacement?: string;
}

/** Values the caller knows and wants found: names and the collector's pseudonym or persona. */
export interface KnownValues {
  readonly names?: readonly string[];
  readonly collector?: readonly string[];
}

/**
 * What: Finds the given values literally in a text.
 * Why: Names and pseudonyms cannot be recognised by rules; only values the
 *   caller lists can be found.
 * Security/quality: No pattern is built from the values; case-insensitive,
 *   whole words only, at least 2 characters.
 */
function findLiteral(text: string, lower: string, values: readonly string[], kind: PersonalDataKind, out: PersonalDataFinding[]): void {
  for (const value of new Set(values.map((n) => n.trim()).filter((n) => n.length >= 2))) {
    const needle = value.toLowerCase();
    for (let at = lower.indexOf(needle); at !== -1; at = lower.indexOf(needle, at + needle.length)) {
      const before = at === 0 ? '' : (text[at - 1] as string);
      const after = text[at + needle.length] ?? '';
      if (!/[\p{L}\p{N}]/u.test(before) && !/[\p{L}\p{N}]/u.test(after)) out.push({ kind, index: at, length: needle.length });
    }
  }
}

/**
 * What: Tells whether a phone candidate has a believable number of digits.
 * Why: The pattern allows separators freely; numbers have 7 to 15 digits
 *   (ITU-T E.164 allows at most 15).
 * Security/quality: Pure helper.
 */
function phoneDigitsOk(value: string): boolean {
  const digits = value.replace(/\D/gu, '').replace(/^00/u, '');
  return digits.length >= 7 && digits.length <= 15;
}

/**
 * What: Finds e-mail addresses, phone numbers, account handles, addresses
 *   with secret values, and the given names and collector values in a text.
 * Why: The export shows these to the person ("ask") or blacks them out.
 * Security/quality: Listed values are matched literally (see findLiteral).
 *   Addresses count only if they hold secret-looking query values, a
 *   fragment, sign-in data or the user's own IP address (the rules of the
 *   web archive). Overlapping findings keep the first and longest, so a
 *   phone number inside an e-mail address or an address is not counted
 *   twice.
 */
export function findPersonalData(input: string, known: KnownValues = {}): PersonalDataFinding[] {
  const text = input.slice(0, MAX_INPUT);
  const raw: PersonalDataFinding[] = [];
  for (const m of text.matchAll(WEB_URL)) {
    const url = m[0].replace(/[.,;:!?]+$/u, '');
    const redacted = redactUrlSecrets(url);
    if (redacted.changed) raw.push({ kind: 'url-secrets', index: m.index, length: url.length, replacement: redacted.url });
  }
  for (const m of text.matchAll(EMAIL)) raw.push({ kind: 'email', index: m.index, length: m[0].length });
  for (const m of text.matchAll(PHONE)) {
    if (phoneDigitsOk(m[0])) raw.push({ kind: 'phone', index: m.index, length: m[0].length });
  }
  for (const m of text.matchAll(HANDLE)) raw.push({ kind: 'identifiers', index: m.index, length: m[0].length });
  const lower = text.toLowerCase();
  findLiteral(text, lower, known.collector ?? [], 'collector', raw);
  findLiteral(text, lower, known.names ?? [], 'mentions', raw);
  raw.sort((a, b) => a.index - b.index || b.length - a.length);
  const out: PersonalDataFinding[] = [];
  let end = -1;
  for (const f of raw) {
    if (f.index < end) continue;
    out.push(f);
    end = f.index + f.length;
  }
  return out;
}

/**
 * What: Blacks out the kinds set to "redact" in a text.
 * Why: Used by every export for free text (titles, descriptions, notes,
 *   link texts).
 * Security/quality: Takes only a decided setting, so "ask" can never reach
 *   this point. Findings are replaced from the end so positions stay right.
 *   Returns how many values of each kind were blacked out, for the export
 *   log.
 */
export function redactPersonalData(
  text: string,
  policy: DecidedPolicy,
  known: KnownValues = {},
): { readonly text: string; readonly counts: Readonly<Record<PersonalDataKind, number>> } {
  const counts: Record<PersonalDataKind, number> = { email: 0, phone: 0, identifiers: 0, mentions: 0, collector: 0, 'url-secrets': 0 };
  // A longer text is refused rather than cut: a cut text would pass the
  // rest through unchecked.
  if (text.length > MAX_INPUT) throw new RangeError('text too long for the personal data filter');
  let out = text;
  const findings = findPersonalData(out, known).filter((f) => policy[f.kind] === 'redact');
  for (const f of findings.reverse()) {
    out = out.slice(0, f.index) + (f.replacement ?? REDACTED_MARKS[f.kind]) + out.slice(f.index + f.length);
    counts[f.kind] += 1;
  }
  return { text: out, counts: Object.freeze(counts) };
}

/**
 * What: The address to export for a structured field (such as finalUrl).
 * Why: Addresses can carry sign-in tokens or signed links; with
 *   "url-secrets" set to redact, those values are replaced and the rest of
 *   the address stays readable.
 * Security/quality: Same rules as the web archive (redactUrlSecrets).
 */
export function exportUrl(url: string, policy: DecidedPolicy): string {
  return policy['url-secrets'] === 'redact' ? redactUrlSecrets(url).url : url;
}

/**
 * What: The pseudonym and persona of the person capturing, as an export
 *   may show them.
 * Why: Even a pseudonym can link a team to a case; with "collector" set to
 *   redact, the export leaves both out.
 * Security/quality: Returns undefined instead of a mark, so no empty
 *   structure hints at a removed value.
 */
export function exportCollector<T extends { readonly pseudonym?: string; readonly persona?: string }>(collector: T | undefined, policy: DecidedPolicy): T | undefined {
  return policy.collector === 'redact' ? undefined : collector;
}

export const PERSONAL_DATA_CHOICE_SCHEMA = 'print-to-pdf/personal-data-choice';
export const PERSONAL_DATA_CHOICE_SCHEMA_VERSION = 1;

/** The legal framework named in a choice: its id and how current it was. */
export interface ChoiceFramework {
  /** "none" or a profile id. */
  readonly id: string;
  readonly checkedAt?: string;
  readonly checkStatus?: 'confirmed' | 'partly' | 'unchecked';
  readonly maintainer?: string;
  /** True if the check was older than the profile's own interval. */
  readonly stale?: boolean;
}

/** The record of a choice, written into the log of an export. */
export interface PersonalDataChoice {
  readonly schema: typeof PERSONAL_DATA_CHOICE_SCHEMA;
  readonly schemaVersion: typeof PERSONAL_DATA_CHOICE_SCHEMA_VERSION;
  readonly at: string;
  /** Case the export belongs to, if any. */
  readonly caseId?: string;
  readonly protectionLevel: 'standard' | 'elevated' | 'high-risk';
  readonly legalFramework: ChoiceFramework;
  readonly policy: DecidedPolicy;
  readonly sources: Readonly<Record<PersonalDataKind, PolicySource>>;
  /** Always true: the person saw the settings and confirmed them. */
  readonly confirmed: true;
}

const UUID_TEXT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

/**
 * What: Builds the record of a personal data choice for an export log.
 * Why: The first export of a case needs an explicit choice, and later
 *   readers must see what was chosen, which legal framework (or none) was
 *   named and how current its profile was, and which presets played a
 *   part.
 * Security/quality: Refuses a setting with "ask" left and a choice that
 *   was not confirmed by the person, so a silent default can never be
 *   logged as a choice. The record holds settings only, no personal data.
 */
export function buildPersonalDataChoice(input: {
  readonly at: string;
  readonly caseId?: string;
  readonly protectionLevel: PersonalDataChoice['protectionLevel'];
  readonly legalFramework: ChoiceFramework;
  readonly resolved: ResolvedPolicy;
  readonly confirmed: boolean;
}): PersonalDataChoice {
  if (input.confirmed !== true) throw new TypeError('the person must confirm the personal data setting');
  if (input.caseId !== undefined && !UUID_TEXT.test(input.caseId)) throw new TypeError('caseId must be a UUID');
  const fw = input.legalFramework;
  if (!/^(?:none|[a-z][a-z0-9]*(?:-[a-z0-9]+){0,4})$/u.test(fw.id)) throw new TypeError('unknown legal framework id');
  if (fw.id === 'none' && (fw.checkedAt !== undefined || fw.checkStatus !== undefined)) throw new TypeError('"none" has no check date');
  return Object.freeze({
    schema: PERSONAL_DATA_CHOICE_SCHEMA,
    schemaVersion: PERSONAL_DATA_CHOICE_SCHEMA_VERSION,
    at: input.at,
    ...(input.caseId === undefined ? {} : { caseId: input.caseId }),
    protectionLevel: input.protectionLevel,
    legalFramework: Object.freeze({ ...fw }),
    policy: decidedPolicy(input.resolved.policy),
    sources: input.resolved.sources,
    confirmed: true,
  });
}
