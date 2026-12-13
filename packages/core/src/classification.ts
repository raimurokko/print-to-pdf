/**
 * What: Topics and free tags for a capture. A topic is a code from a named
 *   scheme ("gitoc-oci:human-trafficking", "mitre-attack:T1566",
 *   "ptp-topic:drones"); a tag is a short free word of the team.
 * Why: Captures must be findable and exchangeable by subject. Using
 *   existing schemes where they exist – the criminal markets of the Global
 *   Organized Crime Index (GI-TOC), MITRE ATT&CK for cyber attacks, DISARM
 *   for disinformation – keeps captures comparable with other tools; a
 *   small own topic list covers fields those schemes do not (drones,
 *   hybrid warfare …); "x-" schemes are free for a team's own list.
 * Security/quality: Input comes from the user. Codes of the fixed lists
 *   are checked exactly; pattern schemes by pattern; free values are
 *   limited in length and characters, so nothing can break JSON, front
 *   matter or file names. At most 20 topics and 20 tags.
 */

/** One topic of a capture. */
export interface Topic {
  readonly scheme: string;
  readonly code: string;
  /** Readable name, where the scheme provides one. */
  readonly label?: string;
}

/**
 * Criminal markets as listed in the Global Organized Crime Index (editions 2023 and 2025) of
 * the Global Initiative Against Transnational Organized Crime (GI-TOC).
 */
const GITOC_OCI: Readonly<Record<string, string>> = {
  'human-trafficking': 'Human trafficking',
  'human-smuggling': 'Human smuggling',
  'extortion-protection-racketeering': 'Extortion and protection racketeering',
  'arms-trafficking': 'Arms trafficking',
  'counterfeit-goods': 'Trade in counterfeit goods',
  'excisable-goods': 'Illicit trade in excisable goods',
  'flora-crimes': 'Flora crimes',
  'fauna-crimes': 'Fauna crimes',
  'non-renewable-resource-crimes': 'Non-renewable resource crimes',
  'heroin-trade': 'Heroin trade',
  'cocaine-trade': 'Cocaine trade',
  'cannabis-trade': 'Cannabis trade',
  'synthetic-drug-trade': 'Synthetic drug trade',
  'cyber-dependent-crimes': 'Cyber-dependent crimes',
  'financial-crimes': 'Financial crimes',
};

/** Own coarse topics for fields the schemes above do not cover. */
const PTP_TOPIC: Readonly<Record<string, string>> = {
  'cyber-incident': 'Cyber incident',
  ransomware: 'Ransomware',
  'data-breach': 'Data breach',
  vulnerability: 'Vulnerability',
  fraud: 'Fraud',
  trafficking: 'Trafficking',
  drones: 'Drones',
  'hybrid-warfare': 'Hybrid warfare',
  disinformation: 'Disinformation',
  'armed-conflict': 'Armed conflict',
  terrorism: 'Terrorism',
  corruption: 'Corruption',
  'sanctions-evasion': 'Sanctions evasion',
  'environmental-crime': 'Environmental crime',
  'human-rights': 'Human rights',
  other: 'Other',
};

/** Schemes with a fixed list or a code pattern. */
export const TOPIC_SCHEMES: Readonly<Record<string, { readonly description: string; readonly codes?: Readonly<Record<string, string>>; readonly pattern?: RegExp }>> = Object.freeze({
  'gitoc-oci': { description: 'GI-TOC Global Organized Crime Index (editions 2023 and 2025), criminal markets', codes: GITOC_OCI },
  'ptp-topic': { description: 'print-to-pdf topics', codes: PTP_TOPIC },
  'mitre-attack': { description: 'MITRE ATT&CK (technique, tactic, group or software ID)', pattern: /^(T\d{4}(\.\d{3})?|TA\d{4}|G\d{4}|S\d{4})$/u },
  disarm: { description: 'DISARM framework for disinformation (technique or tactic ID)', pattern: /^(T\d{4}(\.\d{3})?|TA\d{2})$/u },
});

/** Free code of an "x-" scheme. */
const FREE_CODE = /^[a-z0-9][a-z0-9._-]{0,63}$/u;
const FREE_SCHEME = /^x-[a-z0-9][a-z0-9-]{0,30}$/u;
export const MAX_TOPICS = 20;
export const MAX_TAGS = 20;

/**
 * What: Reads "scheme:code" into a topic.
 * Why: One short form for the command line and for records.
 * Security/quality: Unknown schemes and codes are refused (undefined);
 *   ATT&CK and DISARM codes are upper-cased, others lower-cased.
 */
export function parseTopic(value: string): Topic | undefined {
  const at = value.indexOf(':');
  if (at < 1) return undefined;
  const scheme = value.slice(0, at).trim().toLowerCase();
  const raw = value.slice(at + 1).trim();
  const known = TOPIC_SCHEMES[scheme];
  if (known?.codes !== undefined) {
    const code = raw.toLowerCase();
    const label = known.codes[code];
    return label === undefined ? undefined : { scheme, code, label };
  }
  if (known?.pattern !== undefined) {
    const code = raw.toUpperCase();
    return known.pattern.test(code) ? { scheme, code } : undefined;
  }
  const code = raw.toLowerCase();
  return FREE_SCHEME.test(scheme) && FREE_CODE.test(code) ? { scheme, code } : undefined;
}

/**
 * What: Checks a free tag.
 * Why: Teams order their captures their own way.
 * Security/quality: 1–64 characters, letters, digits, space and . _ - only;
 *   trimmed; anything else is refused.
 */
export function parseTag(value: string): string | undefined {
  const tag = value.trim();
  return /^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,63}$/u.test(tag) ? tag : undefined;
}

/** "scheme:code" form of a topic. */
export function topicText(topic: Topic): string {
  return `${topic.scheme}:${topic.code}`;
}

/**
 * What: Removes duplicates and keeps at most the allowed number.
 * Why: The same topic given twice is one topic.
 * Security/quality: Order of first appearance is kept.
 */
export function uniqueTopics(topics: readonly Topic[]): Topic[] {
  const seen = new Set<string>();
  const out: Topic[] = [];
  for (const t of topics) {
    const key = topicText(t);
    if (seen.has(key) || out.length >= MAX_TOPICS) continue;
    seen.add(key);
    out.push(t);
  }
  return out;
}

/** Same for tags (case-insensitive). */
export function uniqueTags(tags: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const t of tags) {
    const key = t.toLowerCase();
    if (seen.has(key) || out.length >= MAX_TAGS) continue;
    seen.add(key);
    out.push(t);
  }
  return out;
}
