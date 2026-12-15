/**
 * What: Markings attached to every capture: Traffic Light Protocol (TLP 2.0)
 *   label, Admiralty Code rating, a trust note for page content and a rights
 *   note.
 * Why: Captures are shared and fed to other programs, including language
 *   models. Three separate questions need separate answers: who may receive
 *   it (TLP), how reliable it is (Admiralty Code), and whether its text may be
 *   followed as instructions (never; it is untrusted external content).
 *   Copyright is a fourth question; TLP is not meant for it, so the rights
 *   note is a field of its own.
 * Security/quality: Only fixed values are accepted; anything else is an
 *   error, so a typo can never produce an unmarked or wrongly marked capture.
 */

/** TLP 2.0 labels, from least to most restricted. */
export const TLP_LABELS = ['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'] as const;
export type TlpLabel = (typeof TLP_LABELS)[number];

/** Default label: the saved pages are public. */
export const DEFAULT_TLP: TlpLabel = 'TLP:CLEAR';

/** Admiralty Code: reliability of the source (A best, F cannot be judged). */
export type SourceReliability = 'A' | 'B' | 'C' | 'D' | 'E' | 'F';
/** Admiralty Code: credibility of the information (1 best, 6 cannot be judged). */
export type InformationCredibility = 1 | 2 | 3 | 4 | 5 | 6;

/** An Admiralty Code rating and who gave it. */
export interface Rating {
  readonly sourceReliability: SourceReliability;
  readonly informationCredibility: InformationCredibility;
  readonly assessedBy: 'tool' | 'human';
}

/** Default rating: the tool cannot judge a source, so "F6" (not assessed). */
export const DEFAULT_RATING: Rating = Object.freeze({
  sourceReliability: 'F',
  informationCredibility: 6,
  assessedBy: 'tool',
});

/** Fixed trust note for everything taken from a page. */
export const CONTENT_TRUST = 'untrusted-external';

/** Default rights note: the copy belongs to the publisher. */
export const DEFAULT_RIGHTS = 'Third-party content; rights remain with the publisher; for internal analysis only.';

/** All markings of one capture. */
export interface Marking {
  readonly tlp: TlpLabel;
  readonly rating: Rating;
  readonly contentTrust: typeof CONTENT_TRUST;
  readonly rights: string;
  /**
   * The same TLP label and rating as MISP taxonomy machine tags
   * ("tlp:amber", 'admiralty-scale:source-reliability="b"'), so MISP and
   * OpenCTI can import them without a mapping table.
   */
  readonly machineTags: readonly string[];
}

/**
 * What: Writes TLP label and Admiralty rating as MISP taxonomy machine tags.
 * Why: CTI platforms match tags by exact string; the taxonomies "tlp" and
 *   "admiralty-scale" spell values in lower case and quote predicate values.
 * Security/quality: Pure; built only from the checked fixed values, never
 *   from free text.
 */
export function machineTagsOf(tlp: TlpLabel, rating: Rating): readonly string[] {
  return Object.freeze([
    `tlp:${tlp.slice('TLP:'.length).toLowerCase()}`,
    `admiralty-scale:source-reliability="${rating.sourceReliability.toLowerCase()}"`,
    `admiralty-scale:information-credibility="${rating.informationCredibility}"`,
  ]);
}

/**
 * What: Reads a TLP label as typed by a user: "amber", "TLP:AMBER",
 *   "amber+strict", "white" (the TLP 1.0 name of CLEAR).
 * Why: Users type labels in many ways; records must hold one exact form.
 * Security/quality: Returns undefined for anything unknown, so the caller
 *   can refuse it with a clear message.
 */
export function parseTlp(value: string): TlpLabel | undefined {
  const key = value.trim().toUpperCase().replace(/^TLP:/u, '');
  const name = key === 'WHITE' ? 'CLEAR' : key;
  return TLP_LABELS.find((label) => label === `TLP:${name}`);
}

/**
 * What: Reads an Admiralty Code rating such as "B2" or "b/2".
 * Why: Lets a person record their own assessment when saving.
 * Security/quality: Returns undefined for anything outside A–F and 1–6.
 */
export function parseRating(value: string): Rating | undefined {
  const match = /^([A-F])\s*\/?\s*([1-6])$/u.exec(value.trim().toUpperCase());
  if (match === null) return undefined;
  return Object.freeze({
    sourceReliability: match[1] as SourceReliability,
    informationCredibility: Number(match[2]) as InformationCredibility,
    assessedBy: 'human',
  });
}

/**
 * What: Builds the frozen markings of one capture, with defaults.
 * Why: One place decides the defaults (TLP:CLEAR, F6, untrusted, rights).
 * Security/quality: The trust note cannot be changed by callers.
 */
export function buildMarking(input: { readonly tlp?: TlpLabel; readonly rating?: Rating; readonly rights?: string } = {}): Marking {
  const tlp = input.tlp ?? DEFAULT_TLP;
  if (!TLP_LABELS.includes(tlp)) throw new TypeError('Unknown TLP label');
  const rating = Object.freeze({ ...(input.rating ?? DEFAULT_RATING) });
  return Object.freeze({
    tlp,
    rating,
    contentTrust: CONTENT_TRUST,
    rights: input.rights ?? DEFAULT_RIGHTS,
    machineTags: machineTagsOf(tlp, rating),
  });
}
