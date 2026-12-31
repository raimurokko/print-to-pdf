/**
 * What: What the tests of the signing key of an unencrypted case share:
 *   cases of their own in both layouts, keys and statements made by hand, the
 *   whole content of a folder, and the steps at which making a key can fail.
 * Why: A case whose signatures were taken out, and one whose key was only half
 *   made, are put together here from their parts. So they look the same
 *   whatever order the tool writes in, and the tests do not depend on it.
 * Security/quality: Temporary folders and settings folders of their own only;
 *   no network. Signing and passphrases go fast (see testlibs.ts) unless
 *   REAL_SIGNING is set before this module is loaded. The tool is loaded after
 *   that, so a test file must take the tool's functions from here.
 */
import { OWN_HOME } from './ownhome.ts';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, renameSync, rmdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { cp } from 'node:fs/promises';
import { dirname, join, relative, sep } from 'node:path';
import { useTestLibraries } from './testlibs.ts';

/** The variable that keeps the real, slow libraries in place. */
export const REAL_SIGNING = 'PTP_TEST_REAL_SIGNING';
if (process.env[REAL_SIGNING] !== '1') useTestLibraries('signing', 'passphrases');

export const cases = await import('../../src/case.ts');
export const caseOps = await import('../../src/caseops.ts');
export const caseSign = await import('../../src/casesign.ts');
export const caseKeys = await import('../../src/casekeys.ts');
export const ocflCase = await import('../../src/ocflcase.ts');
export const ocfl = await import('../../src/ocfl.ts');
export const plainSign = await import('../../src/plainsign.ts');
const { run } = await import('../../src/run.ts');

export type Layout = 'folder' | 'ocfl';
export const LAYOUTS: readonly Layout[] = ['folder', 'ocfl'];
/** The signing passphrase, another one, and the one of encrypted cases. */
export const SP = 'signatur-passwort-456';
export const OTHER_SP = 'anderes-passwort-789';
export const PP = 'burst swarm slender curve ability various';
/** What every command gets: no network, no device key. */
export const QUIET = ['--no-timestamp', '--no-device', '--no-trusted-list', '--lang', 'en'];
export const KEY_FILE = 'casekey/signing.age';
/** What someone else has put in the place of a key file. */
export const FOREIGN: Uint8Array = new TextEncoder().encode('put here by someone else');
/** The two files of an object's root inventory, in the order they are replaced. */
export const ROOT_INVENTORY = ['inventory.json', 'inventory.json.sha256'] as const;

// The parts of the tool these tests are about, written down here as well: a
// version of the tool without them fails the single test, not the whole file.
export const POINTS = ['sign-checked', 'sign-key-written', 'sign-statement-made', 'sign-version-moved', 'sign-inventory-placed', 'sign-statement-stored', 'sign-case-json-written', 'sign-case-json-placed', 'sign-remembered'] as const;
export type Point = (typeof POINTS)[number];
/** The points at which the version is in the storage, but its root inventory is not whole yet. */
export const STORAGE_POINTS: readonly Point[] = ['sign-version-moved', 'sign-inventory-placed'];
/**
 * What: The points a case in that layout passes; only the storage has a
 *   version to move.
 * Why: A point that never comes would make a test wait for nothing.
 * Security/quality: Pure.
 */
export const pointsOf = (layout: Layout): Point[] => POINTS.filter((p) => layout === 'ocfl' || !STORAGE_POINTS.includes(p));

/** The file steps of making a key. */
export interface SignFs {
  mkdirSync(path: string, options: { mode: number }): void;
  writeFileSync(path: string, data: Uint8Array, options: { flag: 'wx'; mode: number }): void;
  renameSync(from: string, to: string): void;
  rmSync(path: string): void;
  rmdirSync(path: string): void;
}
/** What a test can put into making a key. */
export interface SignHooks {
  readonly pause?: (point: Point) => Promise<void>;
  readonly fs?: SignFs;
  readonly onStop?: (what: 'taken-back' | 'finish-later' | 'left') => void;
}
export interface Signed {
  readonly fingerprint: string;
  readonly seq: number;
  readonly created: boolean;
  readonly finished?: true;
}
/** What a check says about signatures and the key file. */
export interface Checked {
  readonly ok: boolean;
  readonly events: number;
  readonly logMissing?: true;
  readonly problem?: string;
  readonly signatures?: { readonly fingerprint?: string; readonly signedUpTo: number; readonly unsignedAfter: number; readonly problems: readonly string[]; readonly finding?: string };
  readonly signingKeyFile?: string;
}

/** The real file steps, for a test that fails only one of them. */
export const REAL_FS: SignFs = {
  mkdirSync: (path, options) => void mkdirSync(path, options),
  writeFileSync: (path, data, options) => writeFileSync(path, data, options),
  renameSync: (from, to) => renameSync(from, to),
  rmSync: (path) => rmSync(path),
  rmdirSync: (path) => rmdirSync(path),
};

/** The folder for everything a test file makes; it goes with the home folder of the process. */
const root = mkdtempSync(join(process.env['PTP_TEST_ROOT'] ?? OWN_HOME, 'signing-'));
let count = 0;

/**
 * What: SHA-256 as hex.
 * Why: States are compared by the hash of their files.
 * Security/quality: Pure.
 */
export const sha = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');

/**
 * What: A new name in the folder of this test file; nothing is there yet.
 * Why: Tests must not meet in one folder.
 * Security/quality: Only a name; always below the private folder of this
 *   file.
 */
export function newPath(name: string): string {
  count += 1;
  return join(root, `${count}-${name}`);
}

/**
 * What: Everything in a folder: each entry with its kind and the hash of its
 *   content. The folder for building versions and locks is left out.
 * Why: "As before" and "nothing written" are only shown by comparing all.
 * Security/quality: Links are named, never followed.
 */
export function contents(folder: string): Record<string, string> {
  const all: Record<string, string> = {};
  const walk = (path: string): void => {
    const name = relative(folder, path).split(sep).join('/');
    if (name === ocfl.STAGING_FOLDER) return;
    const info = lstatSync(path);
    if (info.isSymbolicLink()) all[name] = `link ${readlinkSync(path)}`;
    else if (info.isDirectory()) {
      all[name] = 'folder';
      for (const n of readdirSync(path)) walk(join(path, n));
    } else all[name] = `file ${sha(readFileSync(path))}`;
  };
  if (existsSync(folder)) walk(folder);
  return all;
}

/**
 * What: The names that differ between two states of a folder.
 * Why: A failure then names the files, not only that something differs.
 * Security/quality: Pure.
 */
export function changed(before: Record<string, string>, now: Record<string, string>): string[] {
  return [...new Set([...Object.keys(before), ...Object.keys(now)])].filter((n) => before[n] !== now[n]).sort();
}

/** A signing key with everything a case holds of it. */
export interface Key {
  readonly caseId: string;
  readonly signing: { readonly alg: 'slh-dsa-sha2-128s'; readonly publicKey: string };
  readonly secretKey: string;
  readonly fingerprint: string;
}

/**
 * What: Makes a signing key for a case, without writing anything.
 * Why: Tests need keys the tool did not put into the case itself.
 * Security/quality: A real key of a test case; it protects nothing.
 */
export function newKey(caseId: string): Key {
  const made = caseSign.newSigningKey();
  const signing = { alg: caseSign.SIGNING_ALG, publicKey: made.publicKey } as const;
  return { caseId, signing, secretKey: made.secretKey, fingerprint: caseSign.fingerprintOf(caseId, signing) };
}

/**
 * What: The content of casekey/signing.age for a key, as the tool writes
 *   it.
 * Why: A key file made by hand must be one the tool opens; a test of its
 *   own shows that.
 * Security/quality: Locked with little work per passphrase, as it protects
 *   nothing.
 */
export async function keyFile(key: Key, passphrase = SP): Promise<Uint8Array> {
  const secret = { schema: 'print-to-pdf/plain-case-signing-key', schemaVersion: 1, caseId: key.caseId, publicKey: key.signing.publicKey, secretKey: key.secretKey };
  return caseKeys.lockWithKey(new TextEncoder().encode(JSON.stringify(secret)), passphrase, true);
}

/**
 * What: A case.json with the public key added, byte for byte as the tool
 *   writes it: the field comes last, two blanks of indent, a line break at
 *   the end.
 * Why: A statement made while the key is made names the hash of these bytes.
 * Security/quality: If the tool wrote them in another way, statements already
 *   made would no longer fit; the tests of finishing would show it.
 */
export function withField(caseJson: Uint8Array, key: Key): Uint8Array {
  const info = JSON.parse(new TextDecoder().decode(caseJson)) as Record<string, unknown>;
  return new TextEncoder().encode(`${JSON.stringify({ ...info, signing: key.signing }, null, 2)}\n`);
}

/**
 * What: One unencrypted case with settings of its own, and the steps the
 *   tests take on it, the same for both layouts.
 * Why: The rules are the same in both, so the tests are, too.
 * Security/quality: The settings lie next to the case and are named in every
 *   call; nothing here ever reads the user's own.
 */
export class TestCase {
  readonly layout: Layout;
  readonly base: string;
  readonly dir: string;
  readonly env: NodeJS.ProcessEnv;

  constructor(layout: Layout, base = newPath(layout)) {
    this.layout = layout;
    this.base = base;
    this.dir = join(base, 'case');
    this.env = { PRINT_TO_PDF_CONFIG_DIR: join(base, 'settings'), SP, OTHER_SP, PP };
    mkdirSync(base, { recursive: true });
  }

  /**
   * What: Makes a case with that many lines, never signed or signed from
   *   the start.
   * Why: Nearly every test starts from such a case.
   * Security/quality: Made with the functions of the tool.
   */
  static async make(layout: Layout, options: { lines?: number; signed?: boolean } = {}): Promise<TestCase> {
    const c = new TestCase(layout);
    await c.init({ signed: options.signed === true });
    for (let n = 1; n < (options.lines ?? 1); n += 1) await c.note();
    return c;
  }

  /**
   * What: Opens the case, with a key if asked.
   * Why: Both layouts take the same options under different names.
   * Security/quality: The settings are always named, never the user's own.
   */
  async init(options: { signed: boolean; hooks?: SignHooks }): Promise<void> {
    const init = (this.layout === 'ocfl' ? ocflCase.initOcflCase : cases.initCase) as (dir: string, o: object) => Promise<unknown>;
    await init(this.dir, { title: 'Hafen Nord', env: this.env, ...(options.signed ? { signingPassphrase: SP } : {}), ...(options.hooks === undefined ? {} : { signHooks: options.hooks }) });
  }

  /**
   * What: "case sign".
   * Why: Both layouts sign through one call, so the tests are the same.
   * Security/quality: The settings are always named, never the user's own.
   */
  sign(options: { passphrase?: string; hooks?: SignHooks } = {}): Promise<Signed> {
    const sign = (this.layout === 'ocfl' ? ocflCase.ocflSign : cases.signPlainCase) as (dir: string, passphrase: string, now: Date, env: NodeJS.ProcessEnv, hooks?: SignHooks) => Promise<Signed>;
    return sign(this.dir, options.passphrase ?? SP, new Date(), this.env, options.hooks);
  }

  /**
   * What: "case note".
   * Why: It is the plainest line without a signature.
   * Security/quality: No time-stamp, so no network.
   */
  async note(): Promise<void> {
    await (this.layout === 'ocfl' ? ocflCase.ocflRemoveOrNote : cases.removeOrNote)(this.dir, 'note', { note: 'a line without a signature' });
  }

  /**
   * What: The check, as the command makes it.
   * Why: It picks the layout by itself, as for a user.
   * Security/quality: Read-only.
   */
  async check(): Promise<Checked> {
    return caseOps.checkAnyCase(this.dir);
  }

  /**
   * What: The check before a capture or a custody line is written.
   * Why: Capturing and custody rely on it alone.
   * Security/quality: May remember the case, but only in the settings of
   *   this test.
   */
  async guard(options: { compareOnly?: boolean } = {}): Promise<void> {
    await (this.layout === 'ocfl' ? ocflCase.guardOcflCase : cases.guardPlainCase)(this.dir, { env: this.env, ...options });
  }

  /**
   * What: Runs the command line with this case's settings; gives the exit
   *   code and all text.
   * Why: Exit codes are only seen there.
   * Security/quality: No network and no device key (see QUIET); the
   *   environment is the one of this case only.
   */
  async cli(...args: string[]): Promise<{ code: number; text: string }> {
    const said: string[] = [];
    const say = (t: string): void => void said.push(t);
    const code = await run([...args, ...QUIET], this.env, { out: say, err: say });
    return { code, text: said.join('\n') };
  }

  async state(): Promise<{ caseId: string; lines: readonly string[]; events: Awaited<ReturnType<typeof caseOps.readAnyCase>>['events']; members: Awaited<ReturnType<typeof caseOps.readAnyCase>>['members'] }> {
    return caseOps.readAnyCase(this.dir);
  }

  path(name: string): string {
    return join(this.dir, ...name.split('/'));
  }

  get json(): Uint8Array {
    return new Uint8Array(readFileSync(this.path('case.json')));
  }

  set json(bytes: Uint8Array) {
    writeFileSync(this.path('case.json'), bytes);
  }

  get hasKeyFile(): boolean {
    return existsSync(this.path(KEY_FILE));
  }

  /**
   * What: Puts bytes in the place of casekey/signing.age.
   * Why: Damaged and foreign key files are made this way.
   * Security/quality: Writes only into this test case.
   */
  putKeyFile(bytes: Uint8Array): void {
    mkdirSync(this.path('casekey'), { recursive: true });
    writeFileSync(this.path(KEY_FILE), bytes);
  }

  /**
   * What: Puts files into the case log's store: a version of its own, or
   *   files next to the log.
   * Why: Statements and foreign files must get into a case without the
   *   tool's own steps.
   * Security/quality: In the storage by its own function, so the inventory
   *   stays right.
   */
  async putLogFiles(files: ReadonlyMap<string, Uint8Array>): Promise<void> {
    if (this.layout === 'ocfl') return (await ocflCase.readOcflCase(this.dir)).store.commitLog(files, new Date());
    for (const [name, bytes] of files) {
      mkdirSync(dirname(this.path(name)), { recursive: true });
      writeFileSync(this.path(name), bytes);
    }
  }

  /**
   * What: Signs a statement over the first lines (all by default) and puts
   *   it into the case.
   * Why: Tests need statements that fit, and ones that do not in exactly
   *   one way.
   * Security/quality: Genuinely signed with the given key.
   */
  async putStatement(key: Key, options: { caseJson: Uint8Array; purpose?: 'state' | 'keyholder-line'; upTo?: number }): Promise<void> {
    const { caseId, lines } = await this.state();
    const covered = lines.slice(0, options.upTo ?? lines.length);
    await this.putLogFiles(new Map([[`signatures/${covered.length}.json`, plainSign.statementBytes(caseId, covered, options.caseJson, key.secretKey, new Date().toISOString(), options.purpose ?? 'state')]]));
  }

  /**
   * What: Writes a line after a statement whose key case.json does not name.
   * Why: The storage takes no line while a statement belongs to no key; so the
   *   key is named while the line is written, and taken out again after it.
   * Security/quality: case.json ends with the very bytes it had before.
   */
  async noteUnder(full: Uint8Array): Promise<void> {
    const before = this.json;
    this.json = full;
    await this.note();
    this.json = before;
  }

  /**
   * What: Takes the key out of case.json, as someone with write access
   *   could.
   * Why: This is the plainest way to hide that a case was signed.
   * Security/quality: Changes only this field of a test case.
   */
  dropField(): void {
    const { signing: _signing, ...info } = JSON.parse(new TextDecoder().decode(this.json)) as Record<string, unknown>;
    this.json = new TextEncoder().encode(`${JSON.stringify(info, null, 2)}\n`);
  }

  /**
   * What: What this device remembers of the case.
   * Why: Tests compare it before and after a step.
   * Security/quality: Read-only, from the settings of this test.
   */
  async pin(): Promise<Awaited<ReturnType<typeof caseSign.readPin>>['pin']> {
    return (await caseSign.readPin(cases.plainPinId((await this.state()).caseId), [], this.env)).pin;
  }

  /**
   * What: Makes this device remember a state of the case.
   * Why: Finishing and signing depend on what the device saw before.
   * Security/quality: Writes only into the settings of this test.
   */
  async remember(pin: { fingerprint: string; seq: number; lineSha256: string; verified: boolean }): Promise<void> {
    await caseSign.writePin(cases.plainPinId((await this.state()).caseId), [this.dir], pin, this.env, true);
  }

  /**
   * What: A copy of the case and its settings as they are now: what a run
   *   leaves that is cut off here.
   * Why: One run then gives the state after a cut at every point.
   * Security/quality: Copied into a private folder of its own.
   */
  async copy(): Promise<TestCase> {
    const to = new TestCase(this.layout);
    await cp(this.base, to.base, { recursive: true });
    return to;
  }

  /**
   * What: Makes the locks of a run that no longer lives look two minutes old.
   * Why: Such a run cannot free them, and the next one waits until they are
   *   old enough.
   * Security/quality: Changes their times only.
   */
  later(): void {
    const old = new Date(Date.now() - 120_000);
    const staging = join(this.dir, ocfl.STAGING_FOLDER);
    const locks = [...(existsSync(staging) ? readdirSync(staging).filter((n) => n.startsWith('lock-')).map((n) => join(staging, n)) : []), `${caseSign.pinFile(this.env)}.lock`];
    for (const lock of locks) if (existsSync(lock)) utimesSync(lock, old, old);
  }

  /**
   * What: The folder of the case log's object in the storage.
   * Why: Tests put back single files of it.
   * Security/quality: Built by the layout function of the tool.
   */
  async logObject(): Promise<string> {
    const { logObject } = JSON.parse(new TextDecoder().decode(this.json)) as { logObject: string };
    return ocfl.objectDir(join(this.dir, ocfl.OCFL_FOLDER), `urn:uuid:${logObject}`);
  }

  /**
   * What: Does a step that writes one version, and leaves the storage as a run
   *   cut off right after the version was moved into place: the root inventory
   *   is still the old one, or (with "placed") only its checksum file is.
   * Why: This is the moment in which a version is there and not yet read.
   * Security/quality: Puts back exactly the bytes from before.
   */
  async halfMoved(step: () => Promise<void>, placed = false): Promise<void> {
    const object = await this.logObject();
    const names = ROOT_INVENTORY.slice(placed ? 1 : 0).map((n) => join(object, n));
    const before = names.map((n) => readFileSync(n));
    await step();
    for (const [i, n] of names.entries()) writeFileSync(n, before[i] as Buffer);
  }
}

/**
 * What: A case as a run leaves it that was cut off just before the last step
 *   of making a key: the key file and one statement are there, case.json does
 *   not name the key yet.
 * Why: This is what "case sign" may finish, and every test of a condition
 *   changes one thing in it.
 * Security/quality: Put together from its parts, so it needs no run that is
 *   cut off. No remembered state, as after a real cut.
 */
export async function almostSigned(layout: Layout, options: { lines?: number; statement?: false | 'state' | 'keyholder-line' } = {}): Promise<{ c: TestCase; key: Key; full: Uint8Array }> {
  const c = await TestCase.make(layout, { lines: options.lines ?? 2 });
  const key = newKey((await c.state()).caseId);
  const full = withField(c.json, key);
  c.putKeyFile(await keyFile(key));
  if (options.statement !== false) await c.putStatement(key, { caseJson: full, purpose: options.statement ?? 'state' });
  return { c, key, full };
}

/**
 * What: The reason of an error the tool gave, or its text if it has none.
 * Why: Tests compare reasons, as texts may change.
 * Security/quality: An error without a reason never looks like one that has
 *   it.
 */
export const reasonOf = (error: unknown): string => (error as { reason?: string }).reason ?? `no reason: ${(error as Error).message}`;

/**
 * What: Waits for a promise that has to fail, and gives its error.
 * Why: The error is looked at more closely afterwards.
 * Security/quality: A step that works although it must not is a failure of
 *   the test.
 */
export async function failure(work: Promise<unknown>, why: string): Promise<Error> {
  const made = await work.then(() => undefined, (error: unknown) => error as Error);
  assert.ok(made !== undefined, `${why}: must fail`);
  return made;
}

/**
 * What: Shows that a step is refused and that it changed neither the case
 *   nor the settings.
 * Why: A refusal that leaves something behind is only half of one.
 * Security/quality: Compares the whole content of both folders.
 */
export async function refused(c: TestCase, step: () => Promise<unknown>, why: string): Promise<Error> {
  const before = [contents(c.dir), contents(join(c.base, 'settings'))] as const;
  const error = await failure(step(), why);
  assert.deepEqual(changed(before[0], contents(c.dir)), [], `${why}: nothing is written into the case`);
  assert.deepEqual(changed(before[1], contents(join(c.base, 'settings'))), [], `${why}: nothing is remembered`);
  return error;
}

/**
 * What: Removes everything this file made.
 * Why: Tests leave nothing behind.
 * Security/quality: Only the folder made above.
 */
export function removeAll(): void {
  rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
}

/**
 * What: The folder for temporary files of a process a test starts: inside
 *   this file's own, so it goes with it.
 * Why: A process that is killed cannot tidy up by itself.
 * Security/quality: Below the private folder of this file, so it goes with
 *   it.
 */
export function ownTemp(): string {
  const temp = newPath('tmp');
  mkdirSync(temp);
  return temp;
}

/** chmod does not lock a file on Windows, and root may read anyway. */
export const NO_LOCKING = process.platform === 'win32' ? 'chmod does not lock files on Windows' : process.getuid?.() === 0 ? 'root may read every file' : false;
/** Links need a special right on Windows. */
export const NO_LINKS = process.platform === 'win32' ? 'links need a special right on Windows' : false;
export const NO_SIGNALS = process.platform === 'win32' ? 'no catchable stop signals on Windows' : false;
