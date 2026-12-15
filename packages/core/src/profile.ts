/**
 * What: Protection levels ("standard", "elevated", "high-risk") and what
 *   each of them switches on: the settings that exist today, and the
 *   protections that are planned but not available yet.
 * Why: People using this tool face very different risks, from a law firm
 *   in the EU to an organisation working under a repressive state. One
 *   named level switches matching protections together, so they are hard
 *   to forget; single switches stay available for experts. Where the right
 *   choice depends on the person's own risk, the tool offers variants and
 *   explains them rather than deciding.
 *   The level may also preset the personal data filter of exports, for
 *   safety reasons only.
 * Security/quality: A level never claims a protection that is not built:
 *   missing ones are listed so the front ends can warn plainly. A level
 *   never switches on something that would make the person less safe
 *   today (for example a private record in plain text). Pure data, no I/O.
 */

import type { PersonalDataAction, PersonalDataKind } from './personaldata.ts';

/** The three protection levels. */
export type ProtectionLevel = 'standard' | 'elevated' | 'high-risk';

/** All levels, from least to most protective. */
export const PROTECTION_LEVELS: readonly ProtectionLevel[] = ['standard', 'elevated', 'high-risk'];

/** Protections that are planned for a level but not built yet. */
export type PlannedProtection =
  /** The case file (Akte) is encrypted at rest. */
  | 'encrypted-case'
  /** Captures go straight into the encrypted case, no plain text on disk. */
  | 'capture-into-case'
  /** Neutral folder and file names (no title, address or date). */
  | 'neutral-names'
  /** Folders synchronised by cloud services are refused. */
  | 'refuse-synced-folders'
  /** No traces outside the case (index, custody files, caches). */
  | 'no-outside-traces'
  /** The case key must sit on a hardware token. */
  | 'hardware-token'
  /** The private record is kept, encrypted to the case. */
  | 'encrypted-private-record';

/** Settings a level sets, if the user does not set them explicitly. */
export interface LevelDefaults {
  /** Ask every time-stamp authority, not only the first. */
  readonly timestampAll: boolean;
  /** Refuse an output folder kept in step by a cloud or sync service (else warn). */
  readonly refuseSyncedFolders: boolean;
  /** Advise keeping captures out of the macOS Spotlight index. */
  readonly spotlightAdvice: boolean;
  /**
   * Preset for the personal data filter of exports, for safety reasons
   * (sources, colleagues, bystanders), never for legal ones. Empty means no
   * preset: the person is asked.
   */
  readonly personalData: Readonly<Partial<Record<PersonalDataKind, PersonalDataAction>>>;
}

/** What a level means. */
export interface LevelProfile {
  readonly level: ProtectionLevel;
  readonly defaults: LevelDefaults;
  /** Protections this level asks for that are not built yet. */
  readonly planned: readonly PlannedProtection[];
}

const PROFILES: Readonly<Record<ProtectionLevel, LevelProfile>> = {
  standard: { level: 'standard', defaults: { timestampAll: false, refuseSyncedFolders: false, spotlightAdvice: false, personalData: {} }, planned: [] },
  elevated: {
    level: 'elevated',
    defaults: { timestampAll: true, refuseSyncedFolders: true, spotlightAdvice: true, personalData: {} },
    planned: ['encrypted-case', 'encrypted-private-record'],
  },
  'high-risk': {
    level: 'high-risk',
    // High risk: an export that leaves the case could expose people; black
    // out contacts, handles, names, the collector's pseudonym and secrets in
    // addresses unless the person decides otherwise.
    defaults: { timestampAll: true, refuseSyncedFolders: true, spotlightAdvice: true, personalData: { email: 'redact', phone: 'redact', identifiers: 'redact', mentions: 'redact', collector: 'redact', 'url-secrets': 'redact' } },
    planned: ['encrypted-case', 'capture-into-case', 'neutral-names', 'no-outside-traces', 'hardware-token', 'encrypted-private-record'],
  },
};

/**
 * What: Reads a level name.
 * Why: Accepts the names users are likely to type.
 * Security/quality: Unknown names give undefined, so the caller refuses
 *   them instead of silently falling back to a weaker level.
 */
export function parseProtectionLevel(value: string): ProtectionLevel | undefined {
  const v = value.trim().toLowerCase();
  if (v === 'standard' || v === '1') return 'standard';
  if (v === 'elevated' || v === 'erhoeht' || v === 'erhöht' || v === '2') return 'elevated';
  if (v === 'high-risk' || v === 'highrisk' || v === 'hochrisiko' || v === '3') return 'high-risk';
  return undefined;
}

/**
 * What: The profile of a level.
 * Why: One table decides what each level switches.
 * Security/quality: Returns frozen data.
 */
export function levelProfile(level: ProtectionLevel): LevelProfile {
  return PROFILES[level];
}
