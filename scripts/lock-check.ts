/**
 * What: Checks the lock file of the dependencies before anything is
 *   installed:
 *   - the lock file has exactly the form npm writes;
 *   - every package comes from registry.npmjs.org, under the name and
 *     version the lock file gives, with a SHA-512 checksum;
 *   - its entries hold only the fields listed below and are only at places
 *     where npm installs to;
 *   - a link leads to a workspace of this repository and has its name;
 *   - no other file is there that npm would read in place of it;
 *   - every package.json and lock file entry asks for other packages by
 *     plain version numbers only;
 *   - every new or changed package is at least 7 days old, has the checksum
 *     the registry gives, and brings no others inside it;
 *   - no package brings an install script that had none before;
 *   - no package and no part of this repository gets an older version of a
 *     package than before;
 *   - a package that stays the same says the same about itself as before;
 *   - .npmrc holds exactly the settings listed below.
 * Why: Harmful versions of packages are mostly found within days. A lock
 *   file is long and hard to read in review, and "npm ci" installs what it
 *   says without asking how old a version is.
 * Security/quality: Uses only Node and git, so it can run before any
 *   dependency is installed. It must see the same packages as npm: whatever
 *   npm could read in another way, or would fetch from a place the lock
 *   file does not show, is a finding. Age, checksum, install scripts and
 *   bundled packages are asked from the registry, as a pull request can
 *   write the lock file as it likes. No answer from the registry or no
 *   state to compare with is a failure, never a pass. There is only
 *   one list of exceptions, LOWERED below, for wanted steps back to an older
 *   version. Every other rule has none: an urgent update has to change this
 *   check. Either way, the exception is in plain sight.
 *   Only package names are sent, the same ones "npm ci" sends.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const REGISTRY = 'https://registry.npmjs.org/';
const MIN_AGE_DAYS = 7;
const DAY_MS = 24 * 60 * 60 * 1000;
/** How long one answer of the registry may take. */
const TIMEOUT_MS = 60_000;
/** How many questions run at the same time. */
const PARALLEL = 8;

/**
 * What: The settings .npmrc must hold, and nothing else.
 * Why: Without them npm would run install scripts and take versions of any
 *   age.
 * Security/quality: Another line could, for example, name another registry,
 *   which npm then uses in place of the one written in the lock file.
 *   "allow-directory=root" lets npm use folders this project names itself,
 *   as it needs for the workspaces. Any other folder in a package.json or in
 *   the lock file is refused by the checks below.
 */
const NPMRC: readonly string[] = [
  'ignore-scripts=true',
  `min-release-age=${MIN_AGE_DAYS}`,
  'allow-directory=root',
  'allow-file=none',
  'allow-git=none',
  'allow-remote=none',
];

/** The fields of a package.json or lock file entry that ask for packages. */
const DEPENDENCY_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const;

/**
 * What: The fields that come from the package itself and stay the same as
 *   long as its version and checksum do.
 * Why: They decide what a package asks for and where it is installed.
 * Security/quality: A lock file that changes one of them alone could hide
 *   who gets an older version: a package no longer says what it asks for,
 *   or a newer copy lies there for show but fits no computer.
 */
const FIXED_FIELDS = [...DEPENDENCY_FIELDS, 'peerDependenciesMeta', 'os', 'cpu', 'libc', 'engines'] as const;

/**
 * What: All fields an entry of the lock file may have.
 * Why: npm also acts on fields it never writes there itself, and some of
 *   them let a package bring others along that this check cannot see.
 * Security/quality: A list of what is allowed, not of what is refused, so
 *   a field nobody thought of is a finding. A new version of npm that
 *   writes another field needs a deliberate change here.
 */
const ENTRY_FIELDS: ReadonlySet<string> = new Set([
  ...['name', 'version', 'resolved', 'integrity', 'link', 'workspaces', 'hasInstallScript'],
  ...['dev', 'optional', 'devOptional', 'peer', 'peerDependenciesMeta', ...DEPENDENCY_FIELDS],
  ...['engines', 'os', 'cpu', 'libc', 'bin', 'license', 'funding', 'deprecated'],
]);

/**
 * What: A plain version or range, such as "1.2.3", "^1.2.0 || >=3" or "*",
 *   with the blanks and the "v" that published packages use.
 * Why: Everything else (an address, a folder, another package's name, a
 *   tag such as "latest") lets npm take something the lock file does not
 *   show.
 * Security/quality: A list of what is allowed, not of what is refused.
 *   Whatever matches must be a version or a range for npm too: text after
 *   "-" or "+" needs three numbers before it, no number follows an "x",
 *   numbers and the whole text have a greatest length, and the ending of an
 *   archive file is refused, as npm then looks for a file. The greatest
 *   length also keeps the check fast, whatever a pull request holds.
 */
const NUMBER = String.raw`\d{1,15}`;
const WORDS = String.raw`[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*`;
const VERSION = String.raw`(?:(?:[~^=]|[<>]=?) *)?v?${NUMBER}(?:\.${NUMBER}(?:\.(?:${NUMBER}(?:-${WORDS})?(?:\+${WORDS})?|[xX*]))?|(?:\.[xX*]){1,2})?`;
const RANGE = String.raw`(?:\*|${VERSION}(?: +- +${VERSION}|(?: +${VERSION})*))`;
const ARCHIVE = String.raw`.*\.(?:[tT][gG][zZ]|[tT][aA][rR](?:\.[gG][zZ])?)$`;
const PLAIN_RANGE = new RegExp(String.raw`^(?!.{257}|${ARCHIVE})${RANGE}(?: *\|\| *${RANGE})*$`, 'u');

/**
 * What: The places of packages and links: "node_modules/<package>", also
 *   several in a row, in the top folder or in a workspace.
 * Why: npm writes no others, but it reads them: "./node_modules/a" is the
 *   same folder as "node_modules/a" for npm, and another entry here.
 * Security/quality: A second spelling, or a copy at a place such as
 *   "packages/node_modules", could make this check see another version than
 *   the one npm installs. No part of a name starts with a dot or is
 *   "node_modules", in upper or lower case, as some file systems do not
 *   tell them apart.
 */
const NAME_PART = String.raw`(?!(?i:node_modules)(?:/|$))[\w~-][\w.~-]*`;
const IN_MODULES = String.raw`node_modules/(?:@${NAME_PART}/)?${NAME_PART}`;
const PLACE = new RegExp(String.raw`^(?:packages/[a-z-]+/)?${IN_MODULES}(?:/${IN_MODULES})*$`, 'u');

/** A complete version: three numbers, then perhaps "-" and "+" with text. */
const FULL_VERSION = new RegExp(String.raw`^(${NUMBER})\.(${NUMBER})\.(${NUMBER})(?:-(${WORDS}))?(?:\+${WORDS})?$`, 'u');

/** One step back to an older version: who gets which package, from, to. */
export interface Lowered {
  /**
   * "<name>@<version>" of a package, with its version after the step;
   * "top folder", or the path of a workspace.
   */
  readonly user: string;
  readonly name: string;
  readonly from: string;
  readonly to: string;
}

/**
 * What: The steps back to an older version that are wanted.
 * Why: Going back can be right, for example to the last checked version
 *   after a harmful one was published.
 * Security/quality: An entry allows exactly one step of one user; all four
 *   parts must fit. It lifts no other rule, and it does not cover versions
 *   that cannot be compared. Remove an entry again once its change is
 *   merged, or the same step would pass unseen a second time.
 */
export const LOWERED: readonly Lowered[] = [];

/** One entry of the lock file, as far as it is checked. */
interface LockEntry extends Readonly<Record<string, unknown>> {
  readonly name?: unknown;
  readonly version?: unknown;
  readonly resolved?: unknown;
  readonly integrity?: unknown;
  readonly link?: unknown;
  readonly hasInstallScript?: unknown;
}

/** What the registry says about one version of a package. */
export interface Published {
  /** Time of publication (ISO 8601); undefined if the version is unknown. */
  readonly at: string | undefined;
  readonly installScript: boolean;
  /** Checksums of the version, separated by blanks; undefined if none. */
  readonly integrity: string | undefined;
  /** Whether the package holds other packages inside it. */
  readonly bundles: boolean;
}

/** Asks the registry about one version of a package. */
export type Lookup = (name: string, version: string) => Promise<Published>;

/** One package from the registry, as the lock file names it. */
interface Package {
  readonly path: string;
  readonly name: string;
  readonly version: string;
  readonly integrity: string;
  readonly script: boolean;
  readonly entry: LockEntry;
  /** Everything that decides what is installed, for comparing two states. */
  readonly identity: string;
}

/**
 * What: Reads the entries of a lock file.
 * Why: Both states, the new one and the one to compare with, are read in
 *   the same way.
 * Security/quality: Only version 3 is taken. Older versions hold a second
 *   list of packages that some versions of npm read instead. The text must
 *   be exactly what npm itself writes, without anything that looks like the
 *   marks of an unfinished merge: npm tries to repair such a file and could
 *   then install other packages than the ones checked here.
 */
function entriesOf(text: string, which: string): Array<[string, LockEntry]> {
  const lock = JSON.parse(text) as { lockfileVersion?: unknown; packages?: unknown } | null;
  if (lock?.lockfileVersion !== 3 || typeof lock.packages !== 'object' || lock.packages === null) throw new Error(`${which}: not a lock file of version 3`);
  if (/<{7}|={7}|>{7}|\|{7}/u.test(text)) throw new Error(`${which}: holds marks of an unfinished merge`);
  if (`${JSON.stringify(lock, null, 2)}\n` !== text) throw new Error(`${which}: not in the exact form npm writes`);
  return Object.entries(lock.packages as Record<string, LockEntry>);
}

/**
 * What: Finds everything in one group of dependencies that is not a plain
 *   version, also in nested groups (as "overrides" may hold).
 * Why: See PLAIN_RANGE.
 * Security/quality: A group of an unexpected kind is a finding as well. An
 *   empty text means "any version"; some published packages use it, so it is
 *   allowed only where the caller says so.
 */
function rangeFindings(where: string, group: unknown, { nested = false, empty = false } = {}): string[] {
  if (group === undefined) return [];
  if (typeof group !== 'object' || group === null || Array.isArray(group)) return [`${where}: not a list of packages and versions`];
  return Object.entries(group).flatMap(([name, range]: [string, unknown]) => {
    if (nested && typeof range === 'object') return rangeFindings(`${where} > ${name}`, range, { nested });
    return typeof range === 'string' && (PLAIN_RANGE.test(range) || (empty && range === '')) ? [] : [`${where} > ${name}: only plain versions are allowed`];
  });
}

/**
 * What: Checks what one package.json asks for.
 * Why: npm follows the package.json where it differs from the lock file.
 * Security/quality: Also covers "overrides", which change the versions of
 *   packages deep in the tree.
 */
export function manifestFindings(path: string, text: string): string[] {
  const manifest = JSON.parse(text) as Record<string, unknown> | null;
  if (typeof manifest !== 'object' || manifest === null) return [`${path}: not a package.json`];
  return [
    ...DEPENDENCY_FIELDS.flatMap((field) => rangeFindings(`${path}: ${field}`, manifest[field])),
    ...rangeFindings(`${path}: overrides`, manifest['overrides'], { nested: true }),
  ];
}

/**
 * What: Sorts the entries of a lock file into packages from the registry
 *   and findings about their source and checksum.
 * Why: Age and scripts can only be asked for a package whose origin is
 *   clear.
 * Security/quality: Name and version come from the address that is really
 *   downloaded and must match the entry; otherwise the age of a harmless
 *   package could be shown for another one. The workspaces of this
 *   repository may have no address, and a link may only lead to one of them
 *   and must bear its name, or it could stand in for a real package.
 *   Entries of packages inside another package, or with a lock file of
 *   their own, are refused through ENTRY_FIELDS: nothing here could say how
 *   old what they bring is or where it comes from. What an entry keeps quiet
 *   about is asked from the registry later (lockFindings).
 */
function readPackages(text: string, which: string): { packages: Package[]; findings: string[] } {
  const entries = entriesOf(text, which);
  const own = new Map(entries.filter(([path]) => !/(?:^|\/)node_modules\//u.test(path)));
  const packages: Package[] = [];
  const findings: string[] = [];
  for (const [path, entry] of entries) {
    if (!own.has(path) && !PLACE.test(path)) {
      findings.push(`${path}: not a place npm installs to`);
      continue;
    }
    const where = path === '' ? 'top folder' : path;
    for (const field of Object.keys(entry)) if (!ENTRY_FIELDS.has(field)) findings.push(`${where}: field "${field}" is not on the list`);
    for (const field of DEPENDENCY_FIELDS) findings.push(...rangeFindings(`${where}: ${field}`, entry[field], { empty: !own.has(path) && entry.link !== true }));
    if (own.has(path)) {
      if (entry.resolved !== undefined || !(path === '' || /^packages\/[a-z-]+$/u.test(path))) findings.push(`${path}: not a workspace of this repository`);
      continue;
    }
    const wanted = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
    if (entry.link === true) {
      const target = typeof entry.resolved === 'string' ? own.get(entry.resolved) : undefined;
      if (target === undefined) findings.push(`${path}: link to something other than a workspace`);
      // npm leaves the name out where it is the same as that of the folder.
      else if ((target.name ?? String(entry.resolved).split('/').pop()) !== wanted) findings.push(`${path}: link to a workspace of another name`);
      continue;
    }
    const source = typeof entry.resolved === 'string' && entry.resolved.startsWith(REGISTRY) ? /^((?:@[\w.~-]+\/)?([\w.~-]+))\/-\/([\w.~+-]+)\.tgz$/u.exec(entry.resolved.slice(REGISTRY.length)) : null;
    const name = source?.[1];
    if (name === undefined) {
      findings.push(`${path}: does not come from ${REGISTRY}`);
      continue;
    }
    if (typeof entry.version !== 'string' || name !== wanted || (entry.name ?? name) !== name || source?.[3] !== `${source?.[2]}-${entry.version}`) {
      findings.push(`${path}: name or version does not match the address it comes from`);
      continue;
    }
    if (typeof entry.integrity !== 'string' || !/^sha512-[A-Za-z0-9+/]{86}==$/u.test(entry.integrity)) {
      findings.push(`${path}: no SHA-512 checksum`);
      continue;
    }
    const script = entry.hasInstallScript === true;
    packages.push({ path, name, version: entry.version, integrity: entry.integrity, script, entry, identity: JSON.stringify([name, entry.version, entry.integrity, script]) });
  }
  return { packages, findings };
}

/**
 * What: Splits a version into the parts that decide its order; undefined if
 *   it is not a complete version.
 * Why: A final version comes after its early ones ("2.0.0-rc.1"). The "~"
 *   that stands for "final" sorts after every text a version may hold.
 * Security/quality: Text after "+" is left out, as it has no order.
 */
function versionParts(version: string): string[] | undefined {
  const match = FULL_VERSION.exec(version);
  return match === null ? undefined : [...match.slice(1, 4), ...(match[4]?.split('.') ?? ['~'])] as string[];
}

/**
 * What: Compares two versions: below 0 if the first is older, above 0 if it
 *   is newer, 0 if neither; undefined if one of them cannot be read.
 * Why: Follows the order of semantic versioning: numbers count as numbers
 *   and come before text, and a longer list of parts comes later. Written
 *   here because no dependency is installed yet when this check runs.
 * Security/quality: The caller has to handle undefined, so a version that
 *   cannot be read does not pass as equal. BigInt keeps long numbers exact.
 */
function compareVersions(a: string, b: string): number | undefined {
  const [x, y] = [versionParts(a), versionParts(b)];
  if (x === undefined || y === undefined) return undefined;
  for (const [i, p] of x.entries()) {
    const q = y[i];
    if (q === undefined) return 1;
    if (p === q) continue;
    const [pNumber, qNumber] = [/^\d+$/u.test(p), /^\d+$/u.test(q)];
    if (pNumber !== qNumber) return pNumber ? -1 : 1;
    const [v, w] = pNumber ? [BigInt(p), BigInt(q)] : [p, q];
    if (v !== w) return v < w ? -1 : 1;
  }
  return x.length - y.length;
}

/**
 * What: Finds the entry a user gets for a package, as Node does: first in
 *   the user's own node_modules, then in each folder above.
 * Why: The lock file may hold several copies of a package; only the place
 *   says who gets which.
 * Security/quality: Like Node, it never looks for a node_modules directly
 *   inside another one, so an entry there cannot pose as the one in use.
 */
function resolveEntry(entries: ReadonlyMap<string, LockEntry>, user: string, name: string): LockEntry | undefined {
  const folders = user === '' ? [] : user.split('/');
  for (let i = folders.length; i >= 0; i--) {
    if (folders[i - 1] === 'node_modules') continue;
    const found = entries.get([...folders.slice(0, i), 'node_modules', name].join('/'));
    if (found !== undefined) return found;
  }
  return undefined;
}

/** The version of a package that one user gets. */
interface Use {
  /** Name of a package, "top folder", or the path of a workspace. */
  readonly user: string;
  /** The user's own version; empty for the top folder and workspaces. */
  readonly own: string;
  readonly name: string;
  readonly version: string;
}

/**
 * What: Lists which version each user gets of each package it asks for.
 *   Users are the top folder, the workspaces and each version of a package.
 * Why: npm may move copies around freely; only what a user gets matters.
 * Security/quality: Of several copies of the same version of a user, the
 *   lowest version counts, and one that cannot be read counts as lower than
 *   all others. The limit of this: if one copy already had such a version
 *   before, another copy that falls back is not noticed. Links to
 *   workspaces have no version and are left out, as is an optional package
 *   that is not installed.
 */
function usesOf(list: ReadonlyArray<[string, LockEntry]>): Use[] {
  const entries = new Map(list);
  const uses = new Map<string, Use>();
  for (const [path, entry] of entries) {
    const user = path === '' ? 'top folder' : path.replace(/^(?:.*\/)?node_modules\//u, '');
    const own = user !== path && path !== '' && typeof entry.version === 'string' ? entry.version : '';
    for (const name of DEPENDENCY_FIELDS.flatMap((field) => Object.keys(entry[field] ?? {}))) {
      const version = resolveEntry(entries, path, name)?.version;
      if (typeof version !== 'string') continue;
      const key = JSON.stringify([user, own, name]);
      const other = uses.get(key)?.version;
      if (other === undefined || versionParts(version) === undefined || (compareVersions(version, other) ?? 0) < 0) uses.set(key, { user, own, name, version });
    }
  }
  return [...uses.values()];
}

/**
 * What: Finds what to compare a use with: that of the same version of the
 *   user before, or else of its highest version before that is not higher.
 * Why: Several versions of a user can be there at once. Each has its own
 *   needs, and an old one that a new package brings along is no step back.
 * Security/quality: Without such a version there is nothing to compare
 *   with. So a package that was removed and comes back later, a workspace
 *   with a new name and a dependency moved to another workspace count as
 *   new; this check does not notice a step back there. A user's own version
 *   that cannot be read is compared only with the very same one.
 */
function useBefore(before: readonly Use[], { user, own, name }: Use): Use | undefined {
  const uses = before.filter((u) => u.user === user && u.name === name);
  const lower = uses.filter((u) => (compareVersions(u.own, own) ?? 1) <= 0).sort((a, b) => compareVersions(b.own, a.own) ?? 0);
  return uses.find((u) => u.own === own) ?? lower[0];
}

/**
 * What: Finds every user that gets an older version of a package than
 *   before.
 * Why: "npm update" may merge two copies of a package into the older one.
 *   That version is neither new nor too young, so no other rule sees it.
 * Security/quality: An older version can bring back faults that were
 *   already mended. A user or package missing on one side is no step back.
 *   Versions that differ and cannot be compared are a finding.
 */
function loweredFindings(lock: string, base: string, lowered: readonly Lowered[]): string[] {
  const before = usesOf(entriesOf(base, 'package-lock.json before the change'));
  return usesOf(entriesOf(lock, 'package-lock.json')).flatMap((use) => {
    const { name, version: to } = use;
    const from = useBefore(before, use)?.version;
    if (from === undefined || from === to) return [];
    const user = use.own === '' ? use.user : `${use.user}@${use.own}`;
    const order = compareVersions(to, from);
    if (order === undefined) return [`${user}: cannot compare ${name} ${to} with ${from}`];
    if (order >= 0 || lowered.some((l) => l.user === user && l.name === name && l.from === from && l.to === to)) return [];
    return [`${user}: gets ${name} ${to} instead of ${from}; if this is wanted, add it to LOWERED in scripts/lock-check.ts`];
  });
}

/**
 * What: Writes a value as text, the same for every order of the keys.
 * Why: The order of keys has no meaning, so another one is no change.
 * Security/quality: The order in lists is kept, and a missing value differs
 *   from an empty one: in doubt there is a finding.
 */
function sortedText(value: unknown): string | undefined {
  return JSON.stringify(value, (_, v: unknown) => (typeof v === 'object' && v !== null && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort()) : v));
}

/**
 * What: Finds packages with the name, version and checksum of one before,
 *   but with other FIXED_FIELDS.
 * Why: The same checksum means the same package, so it cannot ask for
 *   something else now.
 * Security/quality: Compared wherever the package lay before, so moving it
 *   hides nothing. What an entirely new version says about itself is not
 *   checked here. A new version of npm that writes one of these fields in
 *   another way needs a deliberate change of this check.
 */
function fixedFindings(packages: readonly Package[], before: readonly Package[]): string[] {
  return packages.flatMap((p) => {
    const same = before.filter((b) => b.name === p.name && b.version === p.version && b.integrity === p.integrity);
    return FIXED_FIELDS.filter((field) => same.length > 0 && !same.some((b) => sortedText(b.entry[field]) === sortedText(p.entry[field])))
      .map((field) => `${p.path}: ${p.name} ${p.version} has another "${field}" than before`);
  });
}

/** The states to compare, the registry and the present time. */
export interface LockCheck {
  readonly lock: string;
  /** The state before; undefined checks every package as if it were new. */
  readonly base: string | undefined;
  readonly lookup: Lookup;
  readonly now: Date;
  /** Wanted steps back to an older version; LOWERED if not given. */
  readonly lowered?: readonly Lowered[];
}

/**
 * What: Checks a lock file and returns the findings, one line each.
 * Why: Shared by the command and the tests.
 * Security/quality: Source and form of the checksum are checked for every
 *   package; age, scripts, bundled packages and the checksum itself are
 *   compared with the registry for new and changed ones. A script counts as
 *   new if no version of that package had one before. Without a state
 *   before, nothing can be new in that sense, so scripts are then left out
 *   (the settings in .npmrc keep them from running in any case). For the
 *   same reason no step back to an older version is looked for then. An
 *   error of the registry is passed on, so the check ends without a result.
 */
export async function lockFindings({ lock, base, lookup, now, lowered = LOWERED }: LockCheck): Promise<string[]> {
  const { packages, findings } = readPackages(lock, 'package-lock.json');
  const before = base === undefined ? [] : readPackages(base, 'package-lock.json before the change').packages;
  if (base !== undefined) findings.push(...loweredFindings(lock, base, lowered), ...fixedFindings(packages, before));
  const known = new Set(before.map((p) => p.identity));
  const hadScript = new Set(before.filter((p) => p.script).map((p) => p.name));
  const changed = [...new Map(packages.filter((p) => !known.has(p.identity)).map((p) => [p.identity, p])).values()];
  for (let i = 0; i < changed.length; i += PARALLEL) {
    const batch = changed.slice(i, i + PARALLEL);
    const answers = await Promise.all(batch.map((p) => lookup(p.name, p.version)));
    for (const [j, p] of batch.entries()) {
      const { at, installScript, integrity, bundles } = answers[j] as Published;
      const age = now.getTime() - Date.parse(at ?? '');
      // Written so that an unknown or unreadable time is a finding as well.
      if (!(age >= MIN_AGE_DAYS * DAY_MS)) findings.push(`${p.path}: ${p.name} ${p.version} is not yet ${MIN_AGE_DAYS} days old (published: ${at ?? 'unknown'})`);
      if (!(integrity ?? '').split(/\s+/u).includes(p.integrity)) findings.push(`${p.path}: the checksum of ${p.name} ${p.version} is not the one the registry gives`);
      if (bundles) findings.push(`${p.path}: ${p.name} ${p.version} holds other packages inside it`);
      if (base !== undefined && (p.script || installScript) && !hadScript.has(p.name)) findings.push(`${p.path}: ${p.name} ${p.version} brings a new install script`);
    }
  }
  return findings;
}

/**
 * What: Checks the settings of npm in this repository.
 * Why: See NPMRC.
 * Security/quality: Comments and empty lines are free, everything else must
 *   match letter by letter. Lines end where npm ends them, also at a lone
 *   CR.
 */
export function npmrcFindings(text: string): string[] {
  const lines = text.split(/[\r\n]+/u).map((l) => l.trim()).filter((l) => l !== '' && !/^[#;]/u.test(l));
  return [
    ...NPMRC.filter((l) => !lines.includes(l)).map((l) => `.npmrc: "${l}" is missing`),
    ...lines.filter((l) => !NPMRC.includes(l)).map((l) => `.npmrc: "${l}" is not on the list`),
  ];
}

/**
 * What: Makes a lookup that asks a registry over the network.
 * Why: The age of a version is only in the full record of a
 *   package. One answer serves all versions of the same package.
 * Security/quality: Any answer other than 200, a redirect or no answer in
 *   time is an error. A "gyp" build counts as an install script, since npm
 *   runs one for it without being told. Any value for bundled packages
 *   other than none counts as some.
 */
export function registryLookup(registry: string = REGISTRY, timeoutMs: number = TIMEOUT_MS): Lookup {
  type Answer = { time?: Record<string, unknown>; versions?: Record<string, { scripts?: Record<string, unknown>; gypfile?: unknown; bundleDependencies?: unknown; bundledDependencies?: unknown; dist?: { integrity?: unknown } }> };
  const answers = new Map<string, Promise<Answer>>();
  const ask = async (name: string): Promise<Answer> => {
    try {
      const response = await fetch(`${registry}${name.replace('/', '%2f')}`, { redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
      if (response.status !== 200) throw new Error(`status ${response.status}`);
      return (await response.json()) as Answer;
    } catch (error) {
      throw new Error(`No usable answer from the registry about ${name}: ${(error as Error).message}`, { cause: error });
    }
  };
  return async (name, version) => {
    const answer = answers.get(name) ?? ask(name);
    answers.set(name, answer);
    const { time, versions } = await answer;
    const at = time?.[version];
    const found = versions?.[version];
    const scripts = found?.scripts ?? {};
    const integrity = found?.dist?.integrity;
    return {
      at: typeof at === 'string' && found !== undefined ? at : undefined,
      installScript: found?.gypfile === true || ['preinstall', 'install', 'postinstall'].some((s) => s in scripts),
      integrity: typeof integrity === 'string' ? integrity : undefined,
      bundles: [found?.bundleDependencies, found?.bundledDependencies].some((b) => !(b === undefined || b === null || b === false || (Array.isArray(b) && b.length === 0))),
    };
  };
}

/**
 * What: Reads the lock file as it was in a commit.
 * Why: Only what a change brings in is new.
 * Security/quality: An unknown commit, or one without a lock file, throws.
 */
export function lockOf(root: string, commit: string): string {
  const git = (args: readonly string[]): string => execFileSync('git', [...args], { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const id = git(['rev-parse', '--verify', '--end-of-options', `${commit}^{commit}`]).trim();
  return git(['cat-file', 'blob', `${id}:package-lock.json`]);
}

/**
 * What: Finds files that npm would read in place of package-lock.json.
 * Why: Such a file decides what is installed, and nothing here checks it.
 * Security/quality: Works on names from git, not on the file system: where
 *   this check runs, another spelling is another file, but on other systems
 *   npm would open it under the usual name.
 */
export function lockNameFindings(files: readonly string[]): string[] {
  return files.flatMap((file) => {
    const name = file.slice(file.lastIndexOf('/') + 1);
    const folded = name.normalize('NFKC').toUpperCase().toLowerCase();
    return folded === 'npm-shrinkwrap.json' || (folded === 'package-lock.json' && name !== folded) ? [`${file}: npm could read it in place of package-lock.json`] : [];
  });
}

/**
 * What: Checks every package.json git knows in this repository.
 * Why: A workspace can ask for packages just as the top folder can.
 * Security/quality: The list comes from git and not from "workspaces", so a
 *   change of that setting hides nothing. Upper and lower case count as the
 *   same, as they do on some file systems.
 */
function allManifestFindings(root: string, files: readonly string[]): string[] {
  return files.filter((f) => /(?:^|\/)package\.json$/iu.test(f)).flatMap((f) => manifestFindings(f, readFileSync(join(root, f), 'utf8')));
}

/**
 * What: Reads the arguments, runs the checks and prints the findings.
 * Why: Entry point for continuous integration and for local use.
 * Security/quality: Either `--base <commit>` or `--all` must be given, so
 *   a missing state to compare with cannot turn into a check of nothing. A
 *   npm-shrinkwrap.json that git does not know yet is refused as well.
 */
async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const all = args.length === 1 && args[0] === '--all';
  const base = args.length === 2 && args[0] === '--base' && args[1] !== '' && !args[1]?.startsWith('-') ? args[1] : undefined;
  if (!all && base === undefined) {
    console.error('Usage: lock-check.ts --base <commit> | --all');
    process.exitCode = 2;
    return;
  }
  const root = fileURLToPath(new URL('..', import.meta.url));
  const findings = npmrcFindings(existsSync(join(root, '.npmrc')) ? readFileSync(join(root, '.npmrc'), 'utf8') : '');
  const files = execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }).split('\0');
  if (existsSync(join(root, 'npm-shrinkwrap.json')) && !files.includes('npm-shrinkwrap.json')) files.push('npm-shrinkwrap.json');
  findings.push(...lockNameFindings(files), ...allManifestFindings(root, files));
  const lock = readFileSync(join(root, 'package-lock.json'), 'utf8');
  findings.push(...(await lockFindings({ lock, base: base === undefined ? undefined : lockOf(root, base), lookup: registryLookup(), now: new Date() })));
  for (const f of findings) console.error(f.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, (c) => `\\u{${c.codePointAt(0)?.toString(16)}}`));
  console.log(findings.length === 0 ? 'Lock file check passed.' : `${findings.length} finding(s).`);
  process.exitCode = findings.length === 0 ? 0 : 1;
}

// Early versions of Node 24 do not know this value. The script would then end
// without any check, but with the code for "all is well".
if (import.meta.main === undefined) throw new Error('This check needs Node 24.2 or later.');
if (import.meta.main) await main();
