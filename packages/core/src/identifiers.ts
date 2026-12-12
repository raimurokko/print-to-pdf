/**
 * What: Finds candidate identifiers in article text with fixed rules: CVE and
 *   CWE numbers, MITRE ATT&CK IDs, file hashes, IP addresses and domain
 *   names. Network indicators are stored "defanged" (example[.]com).
 * Why: Reports on cyber incidents are later combined by software; these
 *   identifiers are the keys that link articles about the same incident.
 *   Rules are predictable and explainable, unlike guessing.
 * Security/quality: Results are candidates, not checked facts (a version
 *   number can look like an IP address). Defanging keeps indicators from
 *   becoming clickable links or being fetched by tools that read the record.
 *   Input length and result counts are limited; every pattern is linear (no
 *   nested quantifiers), so hostile text cannot make matching slow.
 */

/** Identifier candidates by kind. */
export interface Identifiers {
  readonly cve?: readonly string[];
  readonly cwe?: readonly string[];
  readonly attack?: readonly string[];
  readonly hashes?: readonly string[];
  readonly ips?: readonly string[];
  readonly domains?: readonly string[];
}

/** Most entries kept per kind. */
const MAX_PER_KIND = 200;
/** Most characters searched. */
const MAX_INPUT = 2_000_000;

/**
 * Top-level domains accepted for plain (not defanged) domain names. Without
 * such a list, file names ("report.pdf") and abbreviations would flood the
 * results. Defanged names ("evil[.]xyz") are always accepted.
 */
const COMMON_TLDS = new Set(
  ('com net org info biz io co ai app dev xyz top online site club shop me tv cc ws su ru ua by kz cn hk tw jp kr in ir ' +
    'kp sy tr il ae sa de at ch nl be lu fr it es pt pl cz sk hu ro bg gr se no dk fi ee lv lt is ie uk eu us ca mx br ar ' +
    'cl au nz za ng ke eg gov edu mil int onion').split(' '),
);

/**
 * What: Undoes common defanging, so defanged indicators are found too.
 * Why: Security reports often write "hxxp://evil[.]com" or "1.2.3[.]4".
 * Security/quality: Only used for matching; results are defanged again.
 */
function refang(text: string): string {
  return text
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/giu, '.')
    .replace(/\bhxxp(s?):\/\//giu, 'http$1://')
    .replace(/\[:\]/gu, ':');
}

/**
 * What: Writes a domain or IPv4 address so it is not a working address.
 * Why: Standard practice for sharing indicators.
 * Security/quality: Every dot becomes "[.]"; IPv6 colons become "[:]".
 */
export function defang(value: string): string {
  return value.includes(':') ? value.replace(/:/gu, '[:]') : value.replace(/\./gu, '[.]');
}

/**
 * What: Collects unique matches in order of first appearance.
 * Why: The first mention is usually the most relevant one.
 * Security/quality: Stops at the per-kind limit.
 */
function collect(text: string, pattern: RegExp, map: (m: RegExpExecArray) => string | undefined): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(pattern)) {
    const value = map(m);
    if (value !== undefined) out.add(value);
    if (out.size >= MAX_PER_KIND) break;
  }
  return [...out];
}

/**
 * What: Checks an IPv4 address.
 * Why: The pattern allows any 1–3 digits; each part must be 0–255 without
 *   leading zeros.
 * Security/quality: Pure helper.
 */
function validIpv4(value: string): boolean {
  return value.split('.').every((part) => /^(0|[1-9]\d{0,2})$/u.test(part) && Number(part) <= 255);
}

/**
 * What: Checks an IPv6 candidate with the URL parser.
 * Why: Hand-written IPv6 rules are error-prone; the URL parser is exact.
 *   Times such as "10:30:15" are excluded by requiring "::" or eight groups.
 * Security/quality: No network access; parsing only.
 */
function validIpv6(value: string): boolean {
  if (!value.includes('::') && value.split(':').length !== 8) return false;
  try {
    return new URL(`http://[${value}]/`).hostname !== '';
  } catch {
    return false;
  }
}

/** Longest word checked as a domain name (DNS allows 253 characters). */
const MAX_DOMAIN_WORD = 260;

/**
 * What: Finds domain names, plain or defanged ("evil[.]example").
 * Why: Domains are key indicators in incident reports.
 * Security/quality: The text is first split into words in one linear pass;
 *   each word is then checked on its own and only if it is short. A single
 *   pattern over the whole text would need time that grows with the square
 *   of the input on hostile text such as "a.a.a.a…". Words right after "@"
 *   (mail addresses) are skipped.
 */
function findDomains(original: string): string[] {
  const out = new Set<string>();
  for (const m of original.matchAll(/[a-z0-9.\-[\]()]+/giu)) {
    const word = m[0];
    if (word.length > MAX_DOMAIN_WORD || original[m.index - 1] === '@') continue;
    const defanged = /\[\.\]|\(\.\)/u.test(word);
    const name = refang(word).replace(/^[^a-z0-9]+|[^a-z0-9]+$/giu, '').toLowerCase();
    const parts = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})$/u.exec(name);
    if (parts === null) continue;
    if (defanged || COMMON_TLDS.has(parts[1] as string)) out.add(defang(name));
    if (out.size >= MAX_PER_KIND) break;
  }
  return [...out];
}

/**
 * What: Finds all identifier candidates in a text.
 * Why: Entry point for the capture.
 * Security/quality: See module comment. Empty kinds are left out.
 */
export function findIdentifiers(input: string): Identifiers {
  const original = input.slice(0, MAX_INPUT);
  const text = refang(original);
  const cve = collect(text, /\bCVE-(\d{4})-(\d{4,7})\b/giu, (m) => `CVE-${m[1]}-${m[2]}`);
  const cwe = collect(text, /\bCWE-(\d{1,4})\b/giu, (m) => `CWE-${Number(m[1])}`);
  const attack = collect(text, /\b(T[AS]?\d{4}(?:\.\d{3})?)\b/gu, (m) => {
    const id = m[1] as string;
    return /^TS/u.test(id) ? undefined : id;
  });
  const hashes = collect(text, /(?<![0-9a-f])([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])/giu, (m) => {
    const value = (m[1] as string).toLowerCase();
    return /^(.)\1+$/u.test(value) || !/[a-f]/u.test(value) || !/\d/u.test(value) ? undefined : value;
  });
  const ipv4 = collect(text, /(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)/gu, (m) => (validIpv4(m[1] as string) ? defang(m[1] as string) : undefined));
  const ipv6 = collect(text, /(?<![0-9a-f:])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?![0-9a-f:])/giu, (m) => {
    const value = (m[1] as string).toLowerCase();
    return validIpv6(value) ? defang(value) : undefined;
  });
  const domains = findDomains(original);
  const result: Record<string, string[]> = { cve, cwe, attack, hashes, ips: [...ipv4, ...ipv6], domains };
  return Object.fromEntries(Object.entries(result).filter(([, list]) => list.length > 0)) as Identifiers;
}
