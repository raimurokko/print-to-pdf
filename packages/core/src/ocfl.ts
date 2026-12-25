/**
 * OCFL 1.1: the rules for storage roots, objects and inventories that do
 * not need the file system.
 *
 * What: Object paths after the storage layout extension
 *   "0003-hash-and-id-n-tuple-storage-layout", inventories (build the next
 *   version, check the form, map logical paths to content paths) and the
 *   fixed texts of the conformance files.
 * Why: A case is stored as an OCFL 1.1 storage root, an open and well
 *   described format that other tools (ocfl-py, rocfl) can check in twenty
 *   years without this tool. Keeping the rules here, free of file access,
 *   lets them be tested on their own and used by any reader.
 * Security/quality: Paths are built only from checked parts (no "." or
 *   "..", no empty segments, no leading or trailing "/"); inventories read
 *   from disk are checked for form before any path in them is used.
 */

/** Text of the storage root's conformance declaration file. */
export const OCFL_ROOT_DECLARATION = { name: '0=ocfl_1.1', text: 'ocfl_1.1\n' } as const;
/** Text of an object's conformance declaration file. */
export const OCFL_OBJECT_DECLARATION = { name: '0=ocfl_object_1.1', text: 'ocfl_object_1.1\n' } as const;
/** Type of an OCFL 1.1 inventory. */
export const OCFL_INVENTORY_TYPE = 'https://ocfl.io/1.1/spec/#inventory';
/** Name of the storage layout extension used for every case. */
export const OCFL_LAYOUT_EXTENSION = '0003-hash-and-id-n-tuple-storage-layout';
/** Its configuration: SHA-256, three tuples of three characters. */
export const OCFL_LAYOUT_CONFIG = { extensionName: OCFL_LAYOUT_EXTENSION, digestAlgorithm: 'sha256', tupleSize: 3, numberOfTuples: 3 } as const;
/** Content of ocfl_layout.json in the storage root. */
export const OCFL_LAYOUT_FILE = {
  extension: OCFL_LAYOUT_EXTENSION,
  description: 'Hashed n-tuple directory layout with the encoded object identifier as the last segment (sha256, 3 tuples of 3).',
} as const;
/** Fixed "user" of every version: no person, no address. */
export const OCFL_USER = { name: 'print-to-pdf', address: 'https://github.com/raimurokko/print-to-pdf' } as const;

/** One version of an inventory. */
export interface OcflVersion {
  readonly created: string;
  readonly message: string;
  readonly user: typeof OCFL_USER;
  /** Digest → logical paths. */
  readonly state: Readonly<Record<string, readonly string[]>>;
}

/** An OCFL 1.1 inventory (only the fields this tool writes). */
export interface OcflInventory {
  readonly id: string;
  readonly type: typeof OCFL_INVENTORY_TYPE;
  readonly digestAlgorithm: 'sha256';
  readonly head: string;
  readonly contentDirectory: 'content';
  /** Digest → content paths (relative to the object root). */
  readonly manifest: Readonly<Record<string, readonly string[]>>;
  readonly versions: Readonly<Record<string, OcflVersion>>;
}

/**
 * What: SHA-256 of bytes or text, as lower-case hex.
 * Why: The digest of every inventory, sidecar and content file.
 * Security/quality: Web Crypto, available in every runtime the tool uses.
 */
export async function ocflDigest(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : new Uint8Array(data);
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * What: Encodes an object identifier for the last path segment, as the
 *   layout extension 0003 says: every character other than A–Z, a–z, 0–9,
 *   "-" and "_" becomes "%" and its UTF-8 bytes in lower-case hex; longer
 *   than 100 characters, it is cut to 100 and the full digest is added.
 * Why: The identifier stays readable in the folder name ("urn%3auuid%3a…"),
 *   which helps when a case is looked at by hand.
 * Security/quality: The result contains no "/", "." or other special
 *   characters, so it can never leave its folder.
 */
export function encodeObjectId(id: string, digest: string): string {
  let out = '';
  for (const ch of id) {
    if (/^[A-Za-z0-9_-]$/u.test(ch)) out += ch;
    else for (const b of new TextEncoder().encode(ch)) out += `%${b.toString(16).padStart(2, '0')}`;
  }
  return out.length > 100 ? `${out.slice(0, 100)}-${digest}` : out;
}

/**
 * What: The path of an object below the storage root (layout 0003).
 * Why: Readers find an object from its identifier alone.
 * Security/quality: Built from the digest (hex) and the encoded
 *   identifier only.
 */
export async function ocflObjectPath(id: string): Promise<string> {
  const digest = await ocflDigest(id);
  const tuples: string[] = [];
  for (let i = 0; i < OCFL_LAYOUT_CONFIG.numberOfTuples; i += 1) tuples.push(digest.slice(i * OCFL_LAYOUT_CONFIG.tupleSize, (i + 1) * OCFL_LAYOUT_CONFIG.tupleSize));
  return [...tuples, encodeObjectId(id, digest)].join('/');
}

/**
 * What: Tells whether a logical path is allowed.
 * Why: Logical paths become content paths (folders on disk).
 * Security/quality: Relative, "/"-separated, no empty, "." or ".."
 *   segment, no backslash or control character, at most 1024 characters.
 */
export function isLogicalPath(path: string): boolean {
  if (path === '' || path.length > 1024 || path.startsWith('/') || path.endsWith('/') || path.includes('\\') || /\p{Cc}/u.test(path)) return false;
  return path.split('/').every((part) => part !== '' && part !== '.' && part !== '..');
}

/**
 * What: "v1", "v2" … for version numbers.
 * Why: OCFL names version folders this way (no zero padding here).
 * Security/quality: Positive integers only.
 */
export function versionName(n: number): string {
  if (!Number.isInteger(n) || n < 1) throw new RangeError('Bad version number');
  return `v${n}`;
}

/**
 * What: Number of a version name, or undefined for any other form.
 * Why: Folder names read from disk are checked before use.
 * Security/quality: Exact pattern; nothing else is a version.
 */
export function versionNumber(name: string): number | undefined {
  const m = /^v([1-9][0-9]{0,8})$/u.exec(name);
  return m === null ? undefined : Number(m[1]);
}

/**
 * What: The creation time of a version, rounded down to the minute, in
 *   UTC.
 * Why: Inventories are readable without a key; the exact time is kept in
 *   the case log and its time-stamps, so the inventory says no more than
 *   needed.
 * Security/quality: RFC 3339 with "Z", as OCFL requires a time zone.
 */
export function versionTime(now: Date): string {
  const d = new Date(Math.floor(now.getTime() / 60_000) * 60_000);
  return d.toISOString().replace(/\.\d{3}Z$/u, 'Z');
}

/** The files of a new version: logical path → bytes. */
export type VersionFiles = ReadonlyMap<string, Uint8Array>;

/**
 * What: Builds the inventory after adding a version that keeps every file
 *   of the head and adds the given logical paths.
 * Why: Every step of a case adds files; nothing is ever deleted or
 *   replaced. A file whose content is already stored is not stored again
 *   (OCFL forward delta).
 * Security/quality: Refuses bad logical paths, a logical path the head
 *   already holds with other bytes (so two runs can never silently replace
 *   each other's line; the very same bytes again are skipped, as they
 *   change nothing), and a logical path that would also be a folder of another path
 *   (OCFL forbids that conflict). Returns the inventory and the content
 *   paths to write.
 */
export async function nextInventory(previous: OcflInventory | undefined, id: string, files: VersionFiles, now: Date): Promise<{ inventory: OcflInventory; toWrite: Array<{ contentPath: string; data: Uint8Array }> }> {
  const n = previous === undefined ? 1 : (versionNumber(previous.head) ?? 0) + 1;
  const vname = versionName(n);
  const manifest: Record<string, string[]> = {};
  for (const [d, paths] of Object.entries(previous?.manifest ?? {})) manifest[d] = [...paths];
  const headState = previous === undefined ? {} : (previous.versions[previous.head]?.state ?? {});
  // Logical path → digest of the new state.
  const byPath = new Map<string, string>();
  for (const [d, paths] of Object.entries(headState)) for (const p of paths) byPath.set(p, d);
  const toWrite: Array<{ contentPath: string; data: Uint8Array }> = [];
  for (const [path, data] of files) {
    if (!isLogicalPath(path)) throw new TypeError(`Bad logical path: ${path}`);
    const d = await ocflDigest(data);
    // The same file again (same path, same bytes) changes nothing and is
    // skipped, for example a device's record next to each line it signs.
    // Different bytes under a stored path are refused: stored files never
    // change.
    const stored = byPath.get(path);
    if (stored === d) continue;
    if (stored !== undefined) throw new TypeError(`Logical path exists already with other content: ${path}`);
    byPath.set(path, d);
    if (manifest[d] === undefined) {
      const contentPath = `${vname}/content/${path}`;
      manifest[d] = [contentPath];
      toWrite.push({ contentPath, data });
    }
  }
  // A path may not be both a file and a folder.
  const all = [...byPath.keys()];
  const prefixes = new Set(all.flatMap((p) => p.split('/').slice(0, -1).map((_, i, parts) => parts.slice(0, i + 1).join('/'))));
  for (const p of all) if (prefixes.has(p)) throw new TypeError(`Logical path is also a folder: ${p}`);
  const state: Record<string, string[]> = {};
  for (const [p, d] of [...byPath].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) (state[d] ??= []).push(p);
  const versions: Record<string, OcflVersion> = { ...(previous?.versions ?? {}), [vname]: { created: versionTime(now), message: '', user: OCFL_USER, state } };
  return {
    inventory: { id, type: OCFL_INVENTORY_TYPE, digestAlgorithm: 'sha256', head: vname, contentDirectory: 'content', manifest, versions },
    toWrite,
  };
}

/**
 * What: Inventory as written: stable key order, two-space indent, final
 *   newline.
 * Why: The root inventory must be byte for byte the head version's.
 * Security/quality: One writer of the text for both places.
 */
export function inventoryText(inventory: OcflInventory): string {
  return `${JSON.stringify(inventory, null, 2)}\n`;
}

/**
 * What: Content of the sidecar file "inventory.json.sha256".
 * Why: OCFL requires it next to every inventory.
 * Security/quality: Digest and file name only.
 */
export function sidecarText(digest: string): string {
  return `${digest} inventory.json\n`;
}

/**
 * What: Checks the form of an inventory read from disk.
 * Why: Its paths are used to read files; a hand-made inventory must not
 *   lead anywhere else.
 * Security/quality: Exact set of top-level keys this tool writes, versions
 *   v1…head without gaps, every digest 64 lower-case hex, every content
 *   path inside a version's content folder, every logical path allowed,
 *   every state digest in the manifest. Returns problems (empty if fine).
 */
export function inventoryProblems(value: unknown, expectedId?: string): string[] {
  const problems: string[] = [];
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return ['inventory is not an object'];
  const inv = value as Record<string, unknown>;
  for (const k of Object.keys(inv)) if (!['id', 'type', 'digestAlgorithm', 'head', 'contentDirectory', 'manifest', 'versions', 'fixity'].includes(k)) problems.push(`unknown field ${k}`);
  if (typeof inv.id !== 'string' || inv.id === '') problems.push('no id');
  if (expectedId !== undefined && inv.id !== expectedId) problems.push('id does not match');
  if (inv.type !== OCFL_INVENTORY_TYPE) problems.push('wrong type');
  if (inv.digestAlgorithm !== 'sha256') problems.push('digest algorithm is not sha256');
  if (inv.contentDirectory !== undefined && inv.contentDirectory !== 'content') problems.push('other content directory');
  const head = typeof inv.head === 'string' ? versionNumber(inv.head) : undefined;
  if (head === undefined) problems.push('bad head');
  const isMap = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
  if (!isMap(inv.manifest) || !isMap(inv.versions)) return [...problems, 'manifest or versions missing'];
  const manifest = inv.manifest;
  const inManifest = (d: string): boolean => Object.hasOwn(manifest, d) && /^[0-9a-f]{64}$/u.test(d);
  for (const [d, paths] of Object.entries(manifest)) {
    if (!/^[0-9a-f]{64}$/u.test(d)) problems.push(`bad digest ${d}`);
    if (!Array.isArray(paths) || paths.length === 0) problems.push(`bad manifest entry ${d}`);
    else for (const p of paths) {
      const m = typeof p === 'string' ? /^(v[1-9][0-9]{0,8})\/content\/(.+)$/u.exec(p) : null;
      const vn = m === null ? undefined : versionNumber(m[1] as string);
      if (m === null || vn === undefined || head === undefined || vn > head || !isLogicalPath(m[2] as string)) problems.push(`bad content path ${String(p)}`);
    }
  }
  const names = Object.keys(inv.versions);
  if (head !== undefined) {
    if (names.length !== head || names.some((n) => { const v = versionNumber(n); return v === undefined || v > head; })) problems.push('versions are not v1 to head');
  }
  for (const [name, version] of Object.entries(inv.versions)) {
    if (!isMap(version) || !isMap(version.state) || typeof version.created !== 'string' || Number.isNaN(Date.parse(version.created))) {
      problems.push(`bad version ${name}`);
      continue;
    }
    for (const [d, paths] of Object.entries(version.state)) {
      if (!inManifest(d)) problems.push(`${name}: digest not in manifest`);
      if (!Array.isArray(paths) || paths.some((p) => typeof p !== 'string' || !isLogicalPath(p))) problems.push(`${name}: bad logical path`);
    }
  }
  return problems;
}

/**
 * What: The head state of an inventory as logical path → content path and
 *   digest.
 * Why: Readers open files by their logical name.
 * Security/quality: Only for inventories that passed inventoryProblems;
 *   the first content path of a digest is used.
 */
export function headFiles(inventory: OcflInventory): Map<string, { contentPath: string; digest: string }> {
  const out = new Map<string, { contentPath: string; digest: string }>();
  const state = inventory.versions[inventory.head]?.state ?? {};
  for (const [d, paths] of Object.entries(state)) {
    const contentPath = Object.hasOwn(inventory.manifest, d) ? inventory.manifest[d]?.[0] : undefined;
    if (contentPath === undefined) continue;
    for (const p of paths) out.set(p, { contentPath, digest: d });
  }
  return out;
}

/**
 * What: Finds versions that dropped or changed a file of the version
 *   before.
 * Why: Nothing stored may ever change: a later version that rewrites an
 *   earlier line (same logical path, other content) or leaves a file out
 *   would otherwise pass as a valid OCFL object.
 * Security/quality: Every logical path of v(n-1) must be in v(n) with the
 *   same digest. Returns problems (empty if every version only adds).
 */
export function versionChanges(inventory: OcflInventory): string[] {
  const problems: string[] = [];
  const head = versionNumber(inventory.head) ?? 0;
  const pathsOf = (n: number): Map<string, string> => {
    const out = new Map<string, string>();
    for (const [d, paths] of Object.entries(inventory.versions[versionName(n)]?.state ?? {})) for (const p of paths) out.set(p, d);
    return out;
  };
  let before = pathsOf(1);
  for (let n = 2; n <= head; n += 1) {
    const now = pathsOf(n);
    for (const [p, d] of before) {
      const later = now.get(p);
      if (later === undefined) problems.push(`${versionName(n)}: ${p} left out`);
      else if (later !== d) problems.push(`${versionName(n)}: ${p} changed`);
    }
    before = now;
  }
  return problems;
}
