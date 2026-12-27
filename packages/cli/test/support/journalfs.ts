/**
 * What: Watches every file step a command takes inside one case folder:
 *   numbers it, can let it fail (before, after or half way), and calls back
 *   around it.
 * Why: A step that is cut short must never harm a case, whichever file step
 *   it was. Tests must reach every one of them without knowing their order.
 * Security/quality: Test fixture only, never part of the tool. Replaces the
 *   functions of node:fs and node:fs/promises for this test process; steps
 *   outside the watched folder, and all steps while nothing is watched, are
 *   the real ones. The callbacks are synchronous, so nothing the command
 *   does can come between a step and what a test does at it.
 */
import fs from 'node:fs';
import promises, { type FileHandle } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { join, relative, resolve, sep } from 'node:path';

/** One file step inside the watched folder. */
export interface Step {
  /** Its place in the run, from 1. */
  readonly n: number;
  readonly op: string;
  /** Path inside the case, with forward slashes; "" is the case folder. */
  readonly path: string;
  /** The new name, for steps that have one. */
  readonly to?: string;
  /** "data" puts bytes into a file, "change" changes names or forces data to the disk, "read" changes nothing. */
  readonly kind: 'read' | 'change' | 'data';
}

/** How a step fails: "before" it does anything, "after" it was done, "half" with half of the data, "empty" with none of it. */
export interface Fault {
  readonly at: 'before' | 'after' | 'half' | 'empty';
  readonly code: string;
}

/** What a test does with the steps of a run. */
export interface Plan {
  /** Names the fault of a step, if it has one. */
  readonly fault?: (step: Step) => Fault | undefined;
  readonly before?: (step: Step) => void;
  /** Called only once the step was done. */
  readonly after?: (step: Step) => void;
}

/** How a watched run ended. */
export type Ended<T> = { readonly steps: readonly Step[]; readonly value: T; readonly error?: undefined } | { readonly steps: readonly Step[]; readonly value?: undefined; readonly error: NodeJS.ErrnoException & { readonly reason?: string } };

interface Active {
  readonly dir: string;
  readonly plan: Plan;
  readonly steps: Step[];
}

let active: Active | undefined;
/** True while a callback or a real step runs, so that what they call is not counted. */
let inside = false;
/** Open file numbers and their paths inside the case. */
const numbers = new Map<number, string>();

/** The folder in which data is not really forced to the disk, if any. */
let unforcedRoot: string | undefined;
/** Open file numbers of files in that folder. */
const unforced = new Set<number>();

/**
 * What: From now on, forcing data to the disk below this folder only checks
 *   that the file is still open; undefined turns it back on.
 * Why: The disk takes some milliseconds each time, over half of the time of
 *   thousands of runs, and no test can see whether it was really done: that
 *   takes a power cut. The call itself is still counted, can still fail and
 *   still rejects a closed file.
 * Security/quality: For folders for temporary files only. Windows always
 *   does the real thing, as it refuses it for folders and the tool must cope.
 */
export function skipForcing(root: string | undefined): void {
  unforcedRoot = root === undefined || process.platform === 'win32' ? undefined : resolve(root);
}

/** Whether a path lies in the folder in which nothing is forced to the disk. */
const isUnforced = (path: unknown): boolean => unforcedRoot !== undefined && typeof path === 'string' && resolve(path).startsWith(`${unforcedRoot}${sep}`);

/** The options of a write without "flush", where nothing is forced to the disk. */
const eased = (path: unknown, options: unknown): unknown => (flushes(options) && isUnforced(path) ? { ...(options as object), flush: false } : options);

/** Lets an open file only check that it is open when it is to be forced to the disk (helper). */
function ease(handle: FileHandle, path: unknown): FileHandle {
  if (!isUnforced(path)) return handle;
  // Bound here, so the check is not taken for a reading step of the tool.
  const stat = handle.stat.bind(handle);
  const quiet = async (): Promise<void> => void (await stat());
  return Object.assign(handle, { sync: quiet, datasync: quiet });
}

/** An error of the system with this code, as Node gives it. */
function systemError(code: string, step: Step): NodeJS.ErrnoException {
  return Object.assign(new Error(`${code}: injected, ${step.op} '${step.path}'`), { code, syscall: step.op, path: step.path });
}

/** The path inside the watched folder, or undefined for any other path. */
function insidePath(path: unknown): string | undefined {
  if (active === undefined || inside || (typeof path !== 'string' && !(path instanceof URL) && !Buffer.isBuffer(path))) return undefined;
  const name = relative(active.dir, resolve(path instanceof URL ? path.pathname : path.toString()));
  return name === '..' || name.startsWith(`..${sep}`) ? undefined : name.split(sep).join('/');
}

/**
 * What: Runs something of the test itself, so that its file steps are
 *   neither counted nor made to fail.
 * Why: Callbacks copy and change the watched folder.
 * Security/quality: Synchronous only, so a step of the command can never
 *   slip through uncounted.
 */
function apart<T>(work: () => T): T {
  const was = inside;
  inside = true;
  try {
    return work();
  } finally {
    inside = was;
  }
}

/** Notes a step and tells its fault (helper). */
function begin(op: string, path: string, kind: Step['kind'], to?: string): { step: Step; fault: Fault | undefined; run: Active } {
  const run = active as Active;
  const step: Step = { n: run.steps.length + 1, op, path, kind, ...(to === undefined ? {} : { to }) };
  run.steps.push(step);
  apart(() => run.plan.before?.(step));
  return { step, fault: apart(() => run.plan.fault?.(step)), run };
}

/** The part of the data that still gets written when a step fails half way. */
function part(data: unknown, fault: Fault): Uint8Array {
  const bytes = typeof data === 'string' ? Buffer.from(data) : Buffer.from(data as Uint8Array);
  return fault.at === 'empty' ? bytes.subarray(0, 0) : bytes.subarray(0, Math.floor(bytes.length / 2));
}

/** Runs an asynchronous step with its fault; "cut" writes only a part of the data. */
async function later<T>(op: string, path: string, kind: Step['kind'], real: () => Promise<T>, extra: { to?: string; cut?: (fault: Fault) => Promise<unknown>; undo?: (value: T) => Promise<unknown> } = {}): Promise<T> {
  const { step, fault, run } = begin(op, path, kind, extra.to);
  if (fault?.at === 'before') throw systemError(fault.code, step);
  if (fault?.at === 'half' || fault?.at === 'empty') {
    await extra.cut?.(fault);
    throw systemError(fault.code, step);
  }
  const value = await real();
  apart(() => run.plan.after?.(step));
  if (fault !== undefined) {
    await extra.undo?.(value);
    throw systemError(fault.code, step);
  }
  return value;
}

/** The same for a synchronous step. */
function atOnce<T>(op: string, path: string, kind: Step['kind'], real: () => T, extra: { to?: string; cut?: (fault: Fault) => unknown; undo?: (value: T) => unknown } = {}): T {
  const { step, fault, run } = begin(op, path, kind, extra.to);
  if (fault?.at === 'before') throw systemError(fault.code, step);
  if (fault?.at === 'half' || fault?.at === 'empty') {
    apart(() => extra.cut?.(fault));
    throw systemError(fault.code, step);
  }
  const value = apart(real);
  apart(() => run.plan.after?.(step));
  if (fault !== undefined) {
    apart(() => extra.undo?.(value));
    throw systemError(fault.code, step);
  }
  return value;
}

type AnyFunction = (...args: unknown[]) => unknown;

/** Steps with one path, by kind; the same names exist with "Sync". */
const READS = ['readFile', 'lstat', 'stat', 'readdir', 'access', 'realpath', 'readlink', 'opendir'];
const CHANGES = ['rm', 'unlink', 'rmdir', 'mkdir', 'chmod', 'utimes', 'lutimes', 'truncate'];
const WRITES = ['writeFile', 'appendFile'];
const PAIRS = ['rename', 'link', 'copyFile'];

/**
 * What: Watches the methods of an open file.
 * Why: Data is written and forced to the disk through the handle, not
 *   through a path.
 * Security/quality: The methods are put on this one handle only.
 */
function watchHandle(handle: FileHandle, path: string): FileHandle {
  const own = handle as unknown as Record<string, AnyFunction>;
  const kinds: ReadonlyArray<readonly [string, string, Step['kind']]> = [['writeFile', 'write', 'data'], ['appendFile', 'write', 'data'], ['write', 'write', 'data'], ['sync', 'sync', 'change'], ['datasync', 'sync', 'change'], ['close', 'close', 'change'], ['readFile', 'read', 'read'], ['read', 'read', 'read'], ['stat', 'stat', 'read'], ['truncate', 'truncate', 'change']];
  for (const [name, op, kind] of kinds) {
    const real = (own[name] as AnyFunction).bind(handle);
    own[name] = (...args: unknown[]) => {
      if (active === undefined || inside) return real(...args);
      // A handle that fails to close is closed all the same, as on a real system.
      if (name === 'close') return later(op, path, kind, async () => real(), { cut: async () => real() }).catch(async (error: unknown) => {
        await (real() as Promise<unknown>).catch(() => undefined);
        throw error;
      });
      return later(op, path, kind, async () => real(...args), name === 'write' || name === 'writeFile' || name === 'appendFile' ? { cut: async (fault) => writePart(args[0], fault, real) } : {});
    };
  }
  return handle;
}

/** Writes the part of the data that a failing step still gets written (helper). */
async function writePart(data: unknown, fault: Fault, real: AnyFunction): Promise<void> {
  const bytes = part(data, fault);
  if (bytes.length > 0) await real(bytes);
}

/** Whether the options of a write ask to force the data to the disk. */
const flushes = (options: unknown): boolean => typeof options === 'object' && options !== null && (options as { flush?: unknown }).flush === true;

/** Whether open flags let a file be changed. */
const changing = (flags: unknown): boolean => (typeof flags === 'number' ? (flags & 3) !== 0 : flags !== undefined && flags !== 'r' && flags !== 'rs');

/**
 * What: Puts the watched functions in the place of the real ones.
 * Why: Modules import the functions by name; syncBuiltinESMExports hands the
 *   replaced ones to those that were loaded before, too.
 * Security/quality: Done once, when this module is loaded; without a watched
 *   folder each function only passes its call on.
 */
function install(): void {
  const lib = promises as unknown as Record<string, AnyFunction>;
  const sync = fs as unknown as Record<string, AnyFunction>;
  const [realSyncs, realLibs] = [{ ...sync }, { ...lib }];
  for (const [names, kind] of [[READS, 'read'], [CHANGES, 'change'], [WRITES, 'data'], [PAIRS, 'change']] as const) {
    for (const name of names) {
      const pair = names === PAIRS;
      const given = lib[name] as AnyFunction | undefined;
      const real = given === undefined || names !== WRITES ? given : (...args: unknown[]): unknown => given(args[0], args[1], eased(args[0], args[2]));
      if (real !== undefined) lib[name] = (...args: unknown[]) => {
        const at = insidePath(args[0]) ?? (pair ? insidePath(args[1]) : undefined);
        if (at === undefined) return real(...args);
        const to = pair ? insidePath(args[1]) : undefined;
        const done = later(name, at, kind, async () => real(...args), { ...(to === undefined ? {} : { to }), ...(kind === 'data' ? { cut: async (fault) => real(args[0], part(args[1], fault), args[2]) } : {}) });
        // "flush" forces the data to the disk within the same call.
        return kind === 'data' && flushes(args[2]) ? done.then(async (value) => later('sync', at, 'change', async () => value)) : done;
      };
      const givenSync = sync[`${name}Sync`] as AnyFunction | undefined;
      const realSync = givenSync === undefined || names !== WRITES ? givenSync : (...args: unknown[]): unknown => givenSync(args[0], args[1], eased(args[0], args[2]));
      if (realSync !== undefined) sync[`${name}Sync`] = (...args: unknown[]) => {
        const at = typeof args[0] === 'number' ? (active === undefined || inside ? undefined : numbers.get(args[0])) : (insidePath(args[0]) ?? (pair ? insidePath(args[1]) : undefined));
        if (at === undefined) return realSync(...args);
        const to = pair ? insidePath(args[1]) : undefined;
        const value = atOnce(name, at, kind, () => realSync(...args), { ...(to === undefined ? {} : { to }), ...(kind === 'data' ? { cut: (fault) => realSync(args[0], part(args[1], fault), args[2]) } : {}) });
        return kind === 'data' && flushes(args[2]) ? atOnce('sync', at, 'change', () => value) : value;
      };
    }
  }
  const open = lib['open'] as AnyFunction;
  lib['open'] = async (...args: unknown[]) => {
    const at = insidePath(args[0]);
    if (at === undefined) return ease((await open(...args)) as FileHandle, args[0]);
    const handle = await later('open', at, changing(args[1]) ? 'change' : 'read', async () => open(...args) as Promise<FileHandle>, { undo: (h) => h.close() });
    return watchHandle(ease(handle, args[0]), at);
  };
  const openSync = sync['openSync'] as AnyFunction;
  const closeSync = sync['closeSync'] as AnyFunction;
  const fstatSync = sync['fstatSync'] as AnyFunction;
  sync['openSync'] = (...args: unknown[]) => {
    const at = insidePath(args[0]);
    if (at === undefined) {
      const fd = openSync(...args) as number;
      if (isUnforced(args[0])) unforced.add(fd);
      return fd;
    }
    const fd = atOnce('open', at, changing(args[1]) ? 'change' : 'read', () => openSync(...args) as number, { undo: (n) => closeSync(n) });
    numbers.set(fd, at);
    if (isUnforced(args[0])) unforced.add(fd);
    return fd;
  };
  for (const [name, op, kind] of [['writeSync', 'write', 'data'], ['fsyncSync', 'sync', 'change'], ['fdatasyncSync', 'sync', 'change'], ['closeSync', 'close', 'change'], ['readSync', 'read', 'read'], ['fstatSync', 'stat', 'read']] as const) {
    const given = sync[name] as AnyFunction;
    const real: AnyFunction = op !== 'sync' ? given : (...args) => (unforced.has(args[0] as number) ? void fstatSync(args[0]) : given(...args));
    sync[name] = (...args: unknown[]) => {
      const at = active === undefined || inside ? undefined : numbers.get(args[0] as number);
      if (name === 'closeSync') {
        numbers.delete(args[0] as number);
        unforced.delete(args[0] as number);
      }
      if (at === undefined) return real(...args);
      try {
        return atOnce(op, at, kind, () => real(...args), kind === 'data' ? { cut: (fault) => real(args[0], part(args[1], fault)) } : {});
      } catch (error) {
        if (name === 'closeSync') apart(() => { try { real(...args); } catch { /* already closed */ } });
        throw error;
      }
    };
  }
  // Some functions carry others (realpathSync.native); those stay the real ones.
  for (const [now, before] of [[sync, realSyncs], [lib, realLibs]] as const) for (const [name, real] of Object.entries(before)) if (typeof real === 'function' && now[name] !== real) Object.assign(now[name] as AnyFunction, real);
  syncBuiltinESMExports();
}
install();

/**
 * What: Runs a command and watches its file steps inside one folder; gives
 *   back the steps and how the command ended, never an error.
 * Why: Most of these runs are meant to fail, and the test then looks at
 *   what is on disk.
 * Security/quality: One run at a time, so a fault never hits another run.
 */
export async function watched<T>(dir: string, plan: Plan, work: () => Promise<T>): Promise<Ended<T>> {
  if (active !== undefined) throw new Error('only one watched run at a time');
  const steps: Step[] = [];
  active = { dir: resolve(dir), plan, steps };
  try {
    return { steps, value: await work() };
  } catch (error) {
    return { steps, error: error as NodeJS.ErrnoException };
  } finally {
    active = undefined;
  }
}

/** The fault of step number "n" alone, or with "on" of it and every later one. */
export function failAt(n: number, fault: Fault, on = false): Plan {
  return { fault: (step) => (step.n === n || (on && step.n > n) ? fault : undefined) };
}

/** Whether a step needs room on the disk. */
export const needsRoom = (step: Step): boolean => step.kind === 'data' || step.op === 'mkdir';

/**
 * What: A disk that is full from step number "n" on.
 * Why: On a full disk a new file can often still be made, but stays empty;
 *   renaming and removing go on.
 * Security/quality: Files that were whole before stay as they are.
 */
export function fullFrom(n: number): Plan {
  return { fault: (step) => (step.n < n || !needsRoom(step) ? undefined : { at: step.kind === 'data' ? 'empty' : 'before', code: 'ENOSPC' }) };
}

/** A step in words, for messages of failed tests. */
export const told = (step: Step | undefined): string => (step === undefined ? 'no step' : `${step.n} ${step.op} ${plainName(step.path)}${step.to === undefined ? '' : ` -> ${plainName(step.to)}`}`);

/** A name without its random parts, so runs can be compared. */
export const plainName = (name: string): string => name.replace(/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/gu, '*').replace(/items(__|\/)[0-9a-f-]{36}/gu, 'items$1*');

/**
 * What: Every entry below a folder with a mark of its content.
 * Why: To tell exactly what a run added, changed or removed.
 * Security/quality: Links are named, never followed; nothing but plain files
 *   is read, so a pipe never holds the test.
 */
export function treeOf(dir: string): Map<string, string> {
  return apart(() => {
    const out = new Map<string, string>();
    const walk = (at: string): void => {
      for (const e of fs.readdirSync(join(dir, at), { withFileTypes: true })) {
        const name = at === '' ? e.name : `${at}/${e.name}`;
        if (e.isDirectory()) {
          out.set(name, 'folder');
          walk(name);
        } else out.set(name, e.isFile() ? fs.readFileSync(join(dir, name)).toString('base64') : e.isSymbolicLink() ? `link ${fs.readlinkSync(join(dir, name))}` : 'other');
      }
    };
    walk('');
    return out;
  });
}
