/**
 * What: Reads machine-readable reservations of text and data mining (TDM)
 *   rights for a captured page and sums them up:
 *   - TDMRep (W3C Community Group report of 10 May 2024): the file
 *     /.well-known/tdmrep.json, the HTTP header fields "tdm-reservation" and
 *     "tdm-policy", and the HTML meta elements of the same names;
 *   - robots.txt rules that keep known AI crawlers away from the page.
 * Why: Captured pages are often summarised by a language model later. In
 *   the EU, rights holders may reserve text and data mining of freely
 *   available works in a machine-readable way (Art. 4(3) of Directive (EU)
 *   2019/790). Users should see, before such a step, whether the page carried
 *   such a reservation, where and when it was found. The tool records; it
 *   does not decide what is allowed.
 * Security/quality: Pure functions over untrusted text with size and count
 *   limits; nothing is fetched here. Unknown or malformed values count as
 *   "not set", as the TDMRep report requires. When sources disagree, one
 *   reservation is enough for the summary "reserved": the cautious reading
 *   for the rights holder. "none-found" never means "allowed", because a
 *   reservation may also be written in plain language.
 */

/** Where a finding came from. */
export type TdmSourceKind = 'tdmrep-file' | 'http-header' | 'html-meta' | 'robots-txt';

/** What a check of one source gave. */
export type TdmCheckOutcome = 'found' | 'nothing' | 'missing' | 'failed' | 'off' | 'not-available';

/** Summary over all sources. */
export type TdmStatus = 'reserved' | 'not-reserved' | 'none-found' | 'unknown';

/** A TDMRep statement: 1 = rights reserved, 0 = not reserved. */
export interface TdmClaim {
  readonly reservation: 0 | 1;
  /** Address of the rights holder's TDM policy, if given. */
  readonly policy?: string;
}

/** One finding with its source. */
export interface TdmFinding {
  readonly source: TdmSourceKind;
  /** Address the finding was read from (file or page). */
  readonly url?: string;
  /** TDMRep value (TDMRep sources only). */
  readonly reservation?: 0 | 1;
  readonly policy?: string;
  /** tdmrep.json: the "location" pattern of the rule that applied. */
  readonly location?: string;
  /** robots.txt: AI crawlers named in their own group and kept away from the page. */
  readonly agents?: readonly string[];
  /** robots.txt: true if the rules for all crawlers ("*") keep the page away. */
  readonly allCrawlers?: boolean;
}

/** One source that was looked at, with its outcome. */
export interface TdmCheck {
  readonly source: TdmSourceKind;
  readonly outcome: TdmCheckOutcome;
  /** Short reason, e.g. "HTTP 404" or "time limit". */
  readonly detail?: string;
}

/** The part of the evidence record about TDM reservations. */
export interface TdmEvidence {
  readonly status: TdmStatus;
  /** Effective TDMRep value after the order of precedence, if any was set. */
  readonly tdmrep?: TdmClaim & { readonly from: Exclude<TdmSourceKind, 'robots-txt'> };
  readonly findings: readonly TdmFinding[];
  readonly checked: readonly TdmCheck[];
  /** When the sources were looked at (ISO 8601 with offset). */
  readonly checkedAt: string;
}

/** Limits for untrusted input. */
const MAX_POLICY = 2_000;
const MAX_RULES = 1_000;
const MAX_PATTERN = 1_000;
const MAX_PATH = 8_192;
/** robots.txt: rules kept from one file, and rule comparisons per page. */
const MAX_ROBOTS_RULES = 10_000;
const MAX_COMPARISONS = 50_000;
/** RFC 9309: crawlers must read at least 500 KiB; more is not needed here. */
export const MAX_ROBOTS_BYTES = 512 * 1024;
export const MAX_TDMREP_BYTES = 256 * 1024;

/**
 * What: Reads a TDMRep reservation value.
 * Why: Only 0 and 1 are defined; the report says other values are protocol
 *   errors that leave the value unset.
 * Security/quality: Accepts the number or its one-character text form only.
 */
export function reservationValue(raw: unknown): 0 | 1 | undefined {
  if (raw === 1 || raw === '1') return 1;
  if (raw === 0 || raw === '0') return 0;
  if (typeof raw === 'string' && (raw.trim() === '1' || raw.trim() === '0')) return raw.trim() === '1' ? 1 : 0;
  return undefined;
}

/**
 * What: Checks a policy address.
 * Why: Only web addresses are useful to a reader; anything else is dropped.
 * Security/quality: Length-limited; script and data addresses are refused.
 */
function policyValue(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const value = raw.trim();
  if (value === '' || value.length > MAX_POLICY) return undefined;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : undefined;
  } catch {
    return undefined;
  }
}

/**
 * What: Builds a claim from a reservation and a policy value.
 * Why: Header fields and meta elements carry the same two values.
 * Security/quality: The policy is kept only with a reservation of 1; the
 *   report says it should not be processed with 0.
 */
function claimOf(reservation: unknown, policy: unknown): TdmClaim | undefined {
  const value = reservationValue(reservation);
  if (value === undefined) return undefined;
  const address = value === 1 ? policyValue(policy) : undefined;
  return { reservation: value, ...(address === undefined ? {} : { policy: address }) };
}

/**
 * What: Reads the TDMRep header fields of an HTTP answer.
 * Why: The header applies to exactly the answer that was printed.
 * Security/quality: Header names are compared without case, as HTTP
 *   requires; repeated fields joined by commas are not guessed at.
 */
export function tdmFromHeaders(headers: Readonly<Record<string, string>>): TdmClaim | undefined {
  let reservation: string | undefined;
  let policy: string | undefined;
  for (const [name, value] of Object.entries(headers)) {
    const key = name.toLowerCase();
    if (key === 'tdm-reservation') reservation = value;
    else if (key === 'tdm-policy') policy = value;
  }
  return claimOf(reservation, policy);
}

/**
 * What: Reads the TDMRep meta elements from the page's meta pairs
 *   ([lower-case name, content]).
 * Why: Some publishers state the reservation in the page itself.
 * Security/quality: The first element of each name counts, like for the
 *   other page facts.
 */
export function tdmFromMetas(metas: unknown): TdmClaim | undefined {
  if (!Array.isArray(metas)) return undefined;
  let reservation: string | undefined;
  let policy: string | undefined;
  for (const pair of metas.slice(0, 400)) {
    if (!Array.isArray(pair) || typeof pair[0] !== 'string' || typeof pair[1] !== 'string') continue;
    if (pair[0] === 'tdm-reservation' && reservation === undefined) reservation = pair[1];
    if (pair[0] === 'tdm-policy' && policy === undefined) policy = pair[1];
  }
  return claimOf(reservation, policy);
}

/**
 * What: Turns percent-encoded unreserved characters back into characters.
 * Why: Both RFC 9309 and the TDMRep report compare paths this way, so
 *   "/%7Euser" and "/~user" are the same path.
 * Security/quality: Reserved and non-ASCII characters stay encoded, so the
 *   meaning of the path cannot change.
 */
function normalisePath(path: string): string {
  return path.replace(/%([0-9a-f]{2})/giu, (whole, hex: string) => {
    const ch = String.fromCharCode(Number.parseInt(hex, 16));
    return /^[A-Za-z0-9\-._~]$/u.test(ch) ? ch : whole.toUpperCase();
  });
}

/**
 * What: Tells whether a robots.txt-style pattern matches a path.
 * Why: tdmrep.json "location" and robots.txt rules use the same notation:
 *   "*" stands for any characters, a final "$" ends the match; otherwise
 *   the pattern matches the start of the path.
 * Security/quality: No regular expression is built, so a hostile file
 *   cannot cause catastrophic backtracking: the parts between the "*" are
 *   searched from left to right (the leftmost place is always right for
 *   patterns that only know "*"), which keeps the work close to the length
 *   of the path. Overlong patterns and paths never match.
 */
export function pathMatches(pattern: string, path: string): boolean {
  if (pattern.length > MAX_PATTERN || path.length > MAX_PATH) return false;
  const anchored = pattern.endsWith('$');
  const parts = normalisePath(anchored ? pattern.slice(0, -1) : pattern).split('*');
  const text = normalisePath(path);
  const first = parts[0] ?? '';
  if (!text.startsWith(first)) return false;
  if (parts.length === 1) return !anchored || text.length === first.length;
  let at = first.length;
  for (const part of parts.slice(1, -1)) {
    if (part === '') continue;
    const found = text.indexOf(part, at);
    if (found < 0) return false;
    at = found + part.length;
  }
  const last = parts[parts.length - 1] ?? '';
  if (!anchored) return text.indexOf(last, at) >= 0;
  return text.length - last.length >= at && text.endsWith(last);
}

/**
 * What: Finds the rule of a tdmrep.json file that applies to a path.
 * Why: The report says the first matching rule in the file is the one used.
 * Security/quality: Never throws; a file that is not a JSON array of rules
 *   gives an error text instead. Rules with missing or invalid values are
 *   skipped, at most MAX_RULES are read.
 */
export function readTdmrepFile(text: string, path: string): { readonly claim?: TdmClaim; readonly location?: string; readonly error?: string } {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    // Protection services often answer with an HTML page and status 200.
    return { error: /^\s*</u.test(text) ? 'an HTML page instead of JSON (perhaps a protection page)' : 'not valid JSON' };
  }
  if (!Array.isArray(data)) return { error: 'not a JSON array' };
  for (const rule of data.slice(0, MAX_RULES)) {
    if (rule === null || typeof rule !== 'object') continue;
    const r = rule as Record<string, unknown>;
    const location = r['location'];
    if (typeof location !== 'string' || location === '' || !pathMatches(location, path)) continue;
    const claim = claimOf(r['tdm-reservation'], r['tdm-policy']);
    // A matching rule with an invalid value leaves the value unset.
    return claim === undefined ? { location } : { claim, location };
  }
  return {};
}

/** One group of a robots.txt file. */
export interface RobotsGroup {
  /** Product tokens in lower case ("*" for all crawlers). */
  readonly agents: readonly string[];
  readonly rules: ReadonlyArray<{ readonly allow: boolean; readonly pattern: string }>;
}

/**
 * What: Splits a robots.txt file into groups of crawlers and their rules.
 * Why: RFC 9309: consecutive "user-agent" lines open a group, "allow" and
 *   "disallow" lines belong to the group above them; other lines are
 *   ignored and do not split a group of user-agent lines.
 * Security/quality: Reads at most MAX_ROBOTS_BYTES characters and keeps
 *   at most MAX_ROBOTS_RULES rules; comments and unknown lines are skipped;
 *   never throws.
 */
export function parseRobots(text: string): RobotsGroup[] {
  const groups: Array<{ agents: string[]; rules: Array<{ allow: boolean; pattern: string }> }> = [];
  let current: { agents: string[]; rules: Array<{ allow: boolean; pattern: string }> } | undefined;
  let lastWasAgent = false;
  let kept = 0;
  for (const rawLine of text.slice(0, MAX_ROBOTS_BYTES).split(/\r\n|\r|\n/u)) {
    const line = rawLine.replace(/#.*$/u, '').trim();
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (key === 'user-agent') {
      if (!lastWasAgent || current === undefined) {
        current = { agents: [], rules: [] };
        groups.push(current);
      }
      if (value !== '') current.agents.push(value.toLowerCase());
      lastWasAgent = true;
    } else if (key === 'allow' || key === 'disallow') {
      lastWasAgent = false;
      // An empty "disallow" allows everything and adds no rule.
      if (current !== undefined && value !== '' && kept < MAX_ROBOTS_RULES) {
        current.rules.push({ allow: key === 'allow', pattern: value });
        kept += 1;
      }
    }
    // Other lines (crawl-delay, sitemap …) neither end nor split a group.
  }
  return groups;
}

/**
 * What: Decides whether robots.txt lets one crawler fetch a path.
 * Why: RFC 9309: all groups naming the crawler apply together; without
 *   one, the "*" groups apply. The longest matching rule wins; on equal
 *   length "allow" wins.
 * Security/quality: Product tokens are compared without case; returns
 *   which kind of group decided, so the record can say so. Each rule
 *   compared costs one unit of `budget`; when it runs out, a RangeError
 *   stops the work.
 */
export function robotsAllows(groups: readonly RobotsGroup[], agent: string, path: string, budget: { left: number } = { left: Number.POSITIVE_INFINITY }): { readonly allowed: boolean; readonly by: 'own' | 'all' | 'none' } {
  const token = agent.toLowerCase();
  const own = groups.filter((g) => g.agents.includes(token));
  const used = own.length > 0 ? own : groups.filter((g) => g.agents.includes('*'));
  if (used.length === 0) return { allowed: true, by: 'none' };
  let best: { allow: boolean; length: number } | undefined;
  for (const rule of used.flatMap((g) => g.rules)) {
    budget.left -= 1;
    if (budget.left < 0) throw new RangeError('robots.txt has too many rules');
    if (!pathMatches(rule.pattern, path)) continue;
    const length = rule.pattern.length;
    if (best === undefined || length > best.length || (length === best.length && rule.allow)) best = { allow: rule.allow, length };
  }
  return { allowed: best?.allow ?? true, by: own.length > 0 ? 'own' : 'all' };
}

/**
 * What: Looks at a robots.txt file for rules that keep AI crawlers away
 *   from the page.
 * Why: Many publishers state their wish against AI training only there.
 *   Whether that is a reservation in the legal sense is disputed, so the
 *   record names the crawlers and lets readers judge.
 * Security/quality: `isAiAgent` decides which product tokens count (the
 *   caller holds the list); every listed token and every token in the file
 *   is checked, at most 2,000 in all. Throws a RangeError if the file needs
 *   more than MAX_COMPARISONS rule comparisons (the caller records that).
 */
export function robotsFinding(text: string, path: string, knownAgents: readonly string[], isAiAgent: (token: string) => boolean): Omit<TdmFinding, 'url'> | undefined {
  const groups = parseRobots(text);
  const inFile = groups.flatMap((g) => g.agents).filter((a) => a !== '*' && isAiAgent(a));
  const candidates = [...new Set([...knownAgents.map((a) => a.toLowerCase()), ...inFile])].slice(0, 2_000);
  const named: string[] = [];
  let allCrawlers = false;
  // Crawlers ruled by the same groups get the same answer; it is worked out
  // once. The budget bounds the work for hostile files.
  const budget = { left: MAX_COMPARISONS };
  const answers = new Map<string, ReturnType<typeof robotsAllows>>();
  for (const agent of candidates) {
    const own = groups.flatMap((g, i) => (g.agents.includes(agent) ? [i] : []));
    const key = own.length === 0 ? '*' : own.join(',');
    let decision = answers.get(key);
    if (decision === undefined) {
      decision = robotsAllows(groups, agent, path, budget);
      answers.set(key, decision);
    }
    if (decision.allowed) continue;
    if (decision.by === 'own') named.push(agent);
    else allCrawlers = true;
  }
  if (named.length === 0 && !allCrawlers) return undefined;
  return { source: 'robots-txt', ...(named.length === 0 ? {} : { agents: named.sort() }), ...(allCrawlers ? { allCrawlers: true } : {}) };
}

/**
 * What: Sums up all findings and checks into the record part.
 * Why: One place decides the order of precedence and the summary:
 *   - TDMRep: the file, then the header, then the meta element, each later
 *     one replacing an earlier value (as the report specifies);
 *   - "reserved" if the TDMRep value is 1 or robots.txt keeps AI crawlers
 *     away; "not-reserved" if the TDMRep value is 0 and robots.txt does not;
 *   - "none-found" if at least one source could be looked at, else "unknown".
 * Security/quality: Pure; the input order of findings does not matter.
 */
export function summariseTdm(findings: readonly TdmFinding[], checked: readonly TdmCheck[], checkedAt: string): TdmEvidence {
  const order: Array<Exclude<TdmSourceKind, 'robots-txt'>> = ['tdmrep-file', 'http-header', 'html-meta'];
  let tdmrep: TdmEvidence['tdmrep'];
  for (const source of order) {
    const finding = findings.find((f) => f.source === source && f.reservation !== undefined);
    if (finding?.reservation !== undefined) tdmrep = { reservation: finding.reservation, ...(finding.policy === undefined ? {} : { policy: finding.policy }), from: source };
  }
  const robots = findings.some((f) => f.source === 'robots-txt');
  const looked = checked.some((c) => c.outcome === 'found' || c.outcome === 'nothing' || c.outcome === 'missing');
  const status: TdmStatus = tdmrep?.reservation === 1 || robots ? 'reserved' : tdmrep?.reservation === 0 ? 'not-reserved' : looked ? 'none-found' : 'unknown';
  return {
    status,
    ...(tdmrep === undefined ? {} : { tdmrep }),
    findings: [...findings],
    checked: [...checked],
    checkedAt,
  };
}

/**
 * What: One short line about the result, for the Markdown front matter and
 *   the report.
 * Why: Readers and language models see the reservation next to the text.
 * Security/quality: Built only from fixed words and checked values.
 */
export function tdmLine(tdm: TdmEvidence): string {
  const sources = [...new Set(tdm.findings.map((f) => f.source))].join(', ');
  switch (tdm.status) {
    case 'reserved':
      return `reserved (${sources}) – the rights holder reserves text and data mining; check the rights before any automated analysis`;
    case 'not-reserved':
      return `not reserved (${sources})`;
    case 'none-found':
      return 'no machine-readable reservation found – this does not mean that mining is allowed';
    default:
      return 'not checked';
  }
}
