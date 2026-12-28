/**
 * What: Runs one command that makes an encrypted case, in a worker of the
 *   test process or in a process of its own, with one planned event: a file
 *   step or a point that fails, a change someone else makes meanwhile, or a
 *   hold for a stop signal. Reports every step and what was on disk then.
 * Why: "case init", "case encrypt" and "case rekey" must take back
 *   everything after a failure or a stop at any step. Each run needs a folder
 *   for temporary files of its own, which is a setting of the whole process;
 *   a worker has its own copy of it, so several runs can go side by side.
 * Security/quality: Test fixture only, never part of the tool. The events
 *   reach the tool through run()'s hooks, which neither the command line nor
 *   the environment can reach; the plan is this fixture's own argument.
 */
import fs, { appendFileSync, chmodSync, cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, symlinkSync, truncateSync, writeFileSync, writeSync } from 'node:fs';
import promises from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, sep } from 'node:path';
import { setImmediate as turn } from 'node:timers/promises';
import { isMainThread } from 'node:worker_threads';
import type { MoveFs } from '../../src/ocflcase.ts';
import type { RunHooks } from '../../src/run.ts';
import { type MacDrive, macDrive, numberedLate, removingLinks } from './drives.ts';
import { useTestLibraries } from './testlibs.ts';

/** Something another program does while the command runs. */
export type Act =
  /** Puts every file that differs in "from" into "to", the seal last; those whose path fits the pattern "without" have not arrived yet. */
  | { readonly kind: 'overlay'; readonly from: string; readonly to: string; readonly without?: string }
  | { readonly kind: 'write'; readonly path: string; readonly text: string }
  /** Makes a folder and those above it. */
  | { readonly kind: 'folder'; readonly path: string }
  | { readonly kind: 'append'; readonly path: string; readonly text: string }
  /** Sets the rights of a folder and of every folder in it, or of a file. */
  | { readonly kind: 'rights'; readonly path: string; readonly mode: number }
  /** Puts a link to "to" at a path; what is there is moved to "aside" first, or else to the same name with "-aside". */
  | { readonly kind: 'swap'; readonly path: string; readonly to: string; readonly aside?: string }
  /** The same for the folder in which the entry of a file step lies, whatever its name; only during a step. */
  | { readonly kind: 'swap-around'; readonly to: string; readonly aside: string }
  /** Takes the name of the key share with that number; with "linkTo" by a link. */
  | { readonly kind: 'take-share'; readonly index: number; readonly text: string; readonly linkTo?: string }
  /** Adds text to the key share with that number. */
  | { readonly kind: 'change-share'; readonly index: number; readonly text: string }
  /** Moves a folder to another place; with "mode" a new one with a file of its own takes its name. */
  | { readonly kind: 'exchange'; readonly path: string; readonly to: string; readonly mode?: number }
  /** Makes a file in the working folder, or adds the text if the file is there. */
  | { readonly kind: 'in-work'; readonly name: string; readonly text: string }
  /** Changes one bit of a file in the working folder; its size stays. */
  | { readonly kind: 'flip-in-work'; readonly name: string }
  /** Changes one letter in the first line of a file; the number of lines stays. */
  | { readonly kind: 'first-line'; readonly path: string }
  /** Puts that many files into the folder with the plain text, so removing it takes long. */
  | { readonly kind: 'fill-plain'; readonly count: number };

/** The folders of one run. */
export interface Places {
  readonly target: string;
  readonly shares: string;
  readonly original?: string;
}

/** One run: the command, its folders and what happens to it. */
export interface Plan {
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
  readonly places: Places;
  /** Words that must stay secret; files in the target are searched for them. */
  readonly secrets: readonly string[];
  readonly acts?: ReadonlyArray<{ readonly at: string; readonly act: Act }>;
  /** What someone else does right before or after a file step: the first of that name whose path fits the pattern. */
  readonly during?: ReadonlyArray<{ readonly when: 'before' | 'after'; readonly step: string; readonly path: string; readonly act: Act }>;
  /** The file step with this number fails before it does anything. */
  readonly failStep?: number;
  /** This point fails. */
  readonly failPoint?: string;
  /** Writing the content of this key share (1 is the first) stops half way. */
  readonly cutShare?: number;
  /** The same, but nothing reports it. */
  readonly shortShare?: number;
  /** Every signature made in this run is wrong. */
  readonly badSignatures?: boolean;
  /** From this point on nothing can be signed. */
  readonly noSigningFrom?: string;
  /** This key share (1 is the first) comes out wrong when the key is split. */
  readonly badShare?: number;
  /** The original cannot be locked; the system gives this code. */
  readonly lockFails?: string;
  /** Removing the target's marker works, but reports an error. */
  readonly lostReply?: boolean;
  /** Only in a process of its own: holds at this point for a signal. */
  readonly holdPoint?: string;
  /** Only in a process of its own: a signal comes while this step is done (see countingFs). */
  readonly holdStep?: number;
  /**
   * Only in a process of its own: holds for a signal once the new case is in
   * place: while or after the folder with the plain text is removed, before
   * the settings are written, or when the command has ended. "failed" holds
   * while that folder is removed after the run has failed.
   */
  readonly holdLater?: 'tidying' | 'tidied' | 'settings' | 'end' | 'failed';
  /** The folder with the plain text cannot be removed; the system gives this code. */
  readonly plainStays?: string;
  /** Every step of these names whose path fits fails, also while the run takes back; both are patterns. */
  readonly fails?: ReadonlyArray<{ readonly step: string; readonly path: string }>;
  /** The run writes to a drive on which a Mac keeps "._" files (see drives.ts). */
  readonly macDrive?: MacDrive;
  /** A file gets its number only with its first content (see drives.ts). */
  readonly numberedLate?: boolean;
  /** Removing a folder also removes a link to a folder, as on Windows (see drives.ts). */
  readonly removesLinks?: boolean;
  /** Only in a process of its own: a signal comes while the seal of the original gets its name. */
  readonly signalAtSeal?: boolean;
  /** Only in a process of its own: a signal comes while the original is compared once more, after the case was placed. */
  readonly signalComparing?: boolean;
  /** Only in a process of its own: a signal comes while the lock of the original is made. */
  readonly signalAtLock?: boolean;
  /** Only in a process of its own: a signal comes during the first signature made from this point on. */
  readonly signalSigningFrom?: string;
  /** File, outside the folders of the run, that gets a copy of every case key split and of its shares (see badshares.ts). */
  readonly sharesCopy?: string;
  /** Only in a process of its own: prints each step taken after the signal as "back <name> <path> <files with plain text>". */
  readonly tellBack?: boolean;
  /** Keys derived in earlier runs (see fastslh.ts). */
  readonly derived?: Derived;
}

/** Keys derived from a seed, by that seed (see fastslh.ts). */
export type Derived = ReadonlyArray<readonly [seed: string, key: readonly [publicKey: string, secretKey: string]]>;

/** What was on disk at one moment. */
export interface Look {
  readonly marker: boolean;
  /** Names in the target, without the marker. */
  readonly entries: readonly string[];
  /** Names of the key shares with content. */
  readonly shares: readonly string[];
  /** Content of the lock of the original. */
  readonly lock?: string;
}

/** One file step the command took. */
export interface Step {
  readonly n: number;
  readonly name: string;
  readonly path: string;
  /** For a move or a second name: the new place. */
  readonly to?: string;
  readonly flag?: string;
  readonly look: Look;
}

/** One point the command reached. */
export interface Point {
  readonly name: string;
  /** Number of file steps taken before. */
  readonly after: number;
  readonly look: Look;
  /** Files below the target with something secret in them. */
  readonly leaks: readonly string[];
  /** Whether the working folder holds a case that passes the check without a key. */
  readonly built?: boolean;
  /** The original's seal, to see when a line is added. */
  readonly seal?: string;
}

/** What a run reports. */
export interface Report {
  readonly code: number;
  readonly out: string;
  readonly err: string;
  readonly steps: readonly Step[];
  readonly points: readonly Point[];
  /** Folders made in the folder for temporary files, by name. */
  readonly temporary: readonly string[];
  readonly derived: Derived;
}

const MARK = '.incomplete';
const WORK = /^\.ptp-move-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;

/** An error with a file system code, as Node gives it. */
function coded(code: string, path: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`${code}: injected, '${path}'`), { code, path });
}

/** Names in a folder; none if it is not there. */
function names(folder: string): string[] {
  try {
    return readdirSync(folder).sort();
  } catch {
    return [];
  }
}

/** Content of a file; nothing if it cannot be read. */
function textOf(path: string): string | undefined {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return undefined;
  }
}

/** Every plain file below a folder, by path. */
function filesBelow(folder: string): string[] {
  return names(folder).flatMap((name) => {
    const path = join(folder, name);
    const info = lstatSync(path);
    return info.isDirectory() ? filesBelow(path) : info.isFile() ? [path] : [];
  });
}

/** What is on disk right now. */
function look(places: Places): Look {
  const lock = places.original === undefined ? undefined : textOf(join(places.original, '.lock'));
  const all = names(places.target);
  return {
    marker: all.includes(MARK),
    entries: all.filter((n) => n !== MARK),
    shares: names(places.shares).filter((n) => /^(?!\._).*-share-\d+-of-\d+\.json$/u.test(n) && (textOf(join(places.shares, n)) ?? '') !== ''),
    ...(lock === undefined ? {} : { lock }),
  };
}

/** The working folder in the target, if there is one. */
function workFolder(target: string): string | undefined {
  const name = names(target).find((n) => WORK.test(n));
  return name === undefined ? undefined : join(target, name);
}

/**
 * What: Path of the key share with that number, for the case being made.
 * Why: Its name holds the case's identifier, which "case init" makes only
 *   during the run.
 * Security/quality: Throws if the case is not there yet, so no test passes
 *   because its event never took place.
 */
function sharePath(plan: Plan, index: number): string {
  const shown = names(plan.places.shares).find((n) => !n.startsWith('._') && n.includes(`-share-${index}-of-`));
  if (shown !== undefined) return join(plan.places.shares, shown);
  const work = workFolder(plan.places.target);
  const text = work === undefined ? undefined : textOf(join(work, 'case.json'));
  if (text === undefined) throw new Error('no case in the working folder');
  const count = plan.args[plan.args.indexOf('--plain-shares') + 1] as string;
  return join(plan.places.shares, `${(JSON.parse(text) as { caseId: string }).caseId}-share-${index}-of-${count}.json`);
}

/** Does what another program does (see Act); "during" is the path of the file step it comes with, if any. */
function perform(plan: Plan, act: Act, during?: string): void {
  switch (act.kind) {
    case 'overlay': {
      const differs = filesBelow(act.from).map((p) => relative(act.from, p)).filter((p) => textOf(join(act.from, p)) !== textOf(join(act.to, p)) && (act.without === undefined || !new RegExp(act.without, 'u').test(p.split(sep).join('/'))));
      if (differs.length === 0) throw new Error('nothing to change');
      for (const p of differs.sort((a, b) => Number(a === 'seal.jsonl') - Number(b === 'seal.jsonl'))) cpSync(join(act.from, p), join(act.to, p), { recursive: true, force: true });
      return;
    }
    case 'write':
      // Never over something that is there, so the event is what it says.
      mkdirSync(dirname(act.path), { recursive: true });
      writeFileSync(act.path, act.text, { flag: 'wx' });
      return;
    case 'folder':
      mkdirSync(act.path, { recursive: true });
      return;
    case 'append':
      appendFileSync(act.path, act.text);
      return;
    case 'rights':
      rights(act.path, act.mode);
      return;
    case 'swap':
      mkdirSync(dirname(act.path), { recursive: true });
      if (existsSync(act.path)) renameSync(act.path, act.aside ?? `${act.path}-aside`);
      symlinkSync(act.to, act.path, 'junction');
      return;
    case 'swap-around':
      if (during === undefined) throw new Error('only during a file step');
      return perform(plan, { kind: 'swap', path: dirname(during), to: act.to, aside: act.aside });
    case 'take-share':
      if (act.linkTo === undefined) return perform(plan, { kind: 'write', path: sharePath(plan, act.index), text: act.text });
      mkdirSync(plan.places.shares, { recursive: true });
      symlinkSync(act.linkTo, sharePath(plan, act.index));
      return;
    case 'change-share':
      if (!existsSync(sharePath(plan, act.index))) throw new Error('no such key share');
      appendFileSync(sharePath(plan, act.index), act.text);
      return;
    case 'exchange':
      renameSync(act.path, act.to);
      if (act.mode === undefined) return;
      mkdirSync(act.path);
      writeFileSync(join(act.path, 'mine.txt'), 'mine');
      chmodSync(act.path, act.mode);
      return;
    case 'in-work': {
      const work = workFolder(plan.places.target);
      if (work === undefined) throw new Error('no working folder');
      appendFileSync(join(work, ...act.name.split('/')), act.text);
      return;
    }
    case 'flip-in-work': {
      const work = workFolder(plan.places.target);
      if (work === undefined) throw new Error('no working folder');
      const data = readFileSync(join(work, act.name));
      data[data.length - 1] = (data[data.length - 1] as number) ^ 1;
      writeFileSync(join(work, act.name), data);
      return;
    }
    case 'first-line': {
      const text = readFileSync(act.path, 'utf8');
      const changed = text.replace(/"at":"2/u, '"at":"3');
      if (changed === text) throw new Error('nothing to change');
      writeFileSync(act.path, changed);
      return;
    }
    case 'fill-plain': {
      const plain = names(tmpdir()).filter((n) => n.startsWith('ptp-'));
      if (plain.length !== 1) throw new Error(`one folder with plain text expected: ${plain.join(', ')}`);
      const folder = join(tmpdir(), plain[0] as string, 'more');
      mkdirSync(folder);
      for (let i = 0; i < act.count; i += 1) writeFileSync(join(folder, `${i}.txt`), 'plain');
    }
  }
}

/** Sets the rights of a folder and of every folder in it; the inner ones first while closing. */
export function rights(folder: string, mode: number): void {
  const opening = (mode & 0o200) !== 0;
  if (opening) chmodSync(folder, mode);
  for (const name of names(folder)) if (lstatSync(join(folder, name)).isDirectory()) rights(join(folder, name), mode);
  if (!opening) chmodSync(folder, mode);
}

/** Whether this process has sent itself a signal. */
let stopping = false;

/** Sends this process the signal of Ctrl+C; it is handled once the run waits next. */
function stopNow(where: string): void {
  stopping = true;
  process.stdout.write(`at ${where}\n`);
  process.kill(process.pid, 'SIGINT');
}

/** Waits for good if a signal is on its way, so the run does not go past it. */
async function stopped(): Promise<void> {
  if (!stopping) return;
  setInterval(() => undefined, 1000);
  await new Promise(() => undefined);
}

/** Says where the run holds and waits for good; the parent sends the signal. Ends the process if a planned fault of the lock has not come by then. */
async function hold(where: string): Promise<never> {
  try {
    lockWasRefused();
  } catch (error) {
    // Thrown here, the tool would take it for a fault of its own.
    writeSync(2, `${(error as Error).message}\n`);
    process.exit(99);
  }
  process.stdout.write(`at ${where}\n`);
  setInterval(() => undefined, 1000);
  return new Promise(() => undefined);
}

/**
 * What: The real file steps, each counted and reported, with the planned
 *   event at its step.
 * Why: "At every step" can only be tested if every step is seen; a step the
 *   tool gains later is counted here without a change.
 * Security/quality: Everything that is not a plain look counts as a step.
 *   The tool's own steps are each one quick call, so a signal during one is
 *   handled only once the run waits again and knows that the step is done.
 *   So here: the process sends itself the signal and goes on, but not past
 *   the next step or point (see "stopping"). Placing an entry must also hold
 *   on a drive whose answer is slow; there the run is held before it learns
 *   that its entry has moved.
 */
function countingFs(real: MoveFs, plan: Plan, steps: Step[]): MoveFs {
  let contents = 0;
  const events = [...(plan.during ?? [])];
  const meanwhile = (when: 'before' | 'after', name: string, path: string): void => {
    const i = events.findIndex((e) => e.when === when && e.step === name && new RegExp(e.path, 'u').test(path));
    for (const e of i < 0 ? [] : events.splice(i, 1)) perform(plan, e.act, path);
  };
  const before = (name: string, args: readonly unknown[]): number => {
    const path = String(args[0]);
    const flag = args.map((a) => (typeof a === 'object' && a !== null ? (a as { flag?: string }).flag : undefined)).find((f) => f !== undefined);
    const n = steps.length + 1;
    steps.push({ n, name, path, ...(name === 'rename' || name === 'link' ? { to: String(args[1]) } : {}), ...(flag === undefined ? {} : { flag }), look: look(plan.places) });
    meanwhile('before', name, path);
    if (n === plan.failStep) throw coded('ENOSPC', path);
    if (plan.fails?.some((f) => new RegExp(f.step, 'u').test(name) && new RegExp(f.path, 'u').test(path)) === true) throw coded('EIO', path);
    if (name === 'fillSync' && (contents += 1) === plan.cutShare) {
      const text = String(args[2]);
      real.fillSync(path, Number(args[1]), text.slice(0, text.length / 2));
      throw coded('ENOSPC', path);
    }
    return n;
  };
  const after = (name: string, args: readonly unknown[]): void => {
    meanwhile('after', name, String(args[0]));
    if (name === 'fillSync' && contents === plan.shortShare) truncateSync(String(args[0]), Math.floor(String(args[2]).length / 2));
    if (plan.lostReply === true && name.startsWith('rm') && args[0] === join(plan.places.target, MARK)) throw coded('EIO', String(args[0]));
  };
  const counted = Object.entries(real).map(([name, step]) => {
    if (/^(?:lstat|stat|readdir|readFile|realpath)/u.test(name)) return [name, step];
    const call = step as (...a: unknown[]) => unknown;
    if (name.endsWith('Sync')) {
      return [name, (...args: unknown[]) => {
        // Only a stop signal makes the tool take back in steps like these.
        if (plan.tellBack === true && /^(?:rm|rmdir|unlink)Sync$/u.test(name)) writeSync(1, `back ${name} ${String(args[0])} ${filesBelow(tmpdir()).length}\n`);
        const n = before(name, args);
        try {
          const result = call(...args);
          after(name, args);
          return result;
        } finally {
          // Also a step that is refused, such as a marker that is there.
          if (n === plan.holdStep) stopNow(`${n} ${name}`);
        }
      }];
    }
    return [name, async (...args: unknown[]) => {
      // Lets a waiting signal in, but not while folders and their marker are
      // made: the tool does that in one go. Should it wait there after all,
      // the signal is handled there, and what is left shows.
      if (name !== 'mkdir' && !(name === 'writeFile' && basename(String(args[0])) === MARK)) {
        await turn();
        await stopped();
      }
      const n = before(name, args);
      let result: unknown;
      try {
        result = await call(...args);
      } catch (error) {
        // A step a drive refuses (a hard link) can be interrupted as well.
        if (n === plan.holdStep) await hold(`${n} ${name}`);
        throw error;
      }
      after(name, args);
      if (n === plan.holdStep) {
        if (/^(?:link|rename|unlink)$/u.test(name)) await hold(`${n} ${name}`);
        stopNow(`${n} ${name}`);
      }
      return result;
    }];
  });
  return Object.fromEntries(counted) as MoveFs;
}

/**
 * What: Notes every folder made directly in the folder for temporary files.
 * Why: A check that must come before the first plain text is shown by no
 *   such folder ever being made, not by none being left.
 * Security/quality: Replaces the functions for this worker or process only;
 *   the real ones still do the work.
 */
function noteTemporary(made: string[]): void {
  const note = (path: unknown): void => {
    const parts = relative(tmpdir(), String(path)).split(sep);
    if (parts[0] !== undefined && parts[0] !== '' && parts[0] !== '..' && !made.includes(parts[0])) made.push(parts[0]);
  };
  const { mkdtemp, mkdir } = promises;
  Object.assign(promises, {
    mkdtemp: async (...args: Parameters<typeof mkdtemp>) => {
      const path = await mkdtemp(...args);
      note(path);
      return path;
    },
    mkdir: async (...args: Parameters<typeof mkdir>) => {
      note(args[0]);
      return mkdir(...args);
    },
  });
  syncBuiltinESMExports();
}

/** Set while a run is to be refused the lock of the original and has not been yet. */
let lockStillToFail = false;

/** What happens at the two moments of making the lock: when its file is to be made, and when its text is to be written into it. */
interface AtLock {
  readonly made?: () => void;
  readonly written?: () => void;
}

/**
 * What: Calls back right before the lock of the original is made and right
 *   before its text is written; throwing there makes that step fail.
 * Why: The tool opens the lock as a new file and then writes through the
 *   number of the open file, so the name alone does not tell what is written.
 * Security/quality: Replaces the functions for this worker or process only;
 *   every other file is treated as usual. Only opening to write counts.
 */
function aroundLock(original: string, { made, written }: AtLock): void {
  const lock = join(original, '.lock');
  const real = { open: fs.openSync, write: fs.writeFileSync, close: fs.closeSync };
  /** Numbers under which the lock is open to be written. */
  const open = new Set<number>();
  Object.assign(fs, {
    openSync: (...args: Parameters<typeof real.open>) => {
      const mine = String(args[0]) === lock && /[wa+]/u.test(String(args[1] ?? 'r'));
      if (mine) made?.();
      const handle = real.open(...args);
      if (mine) open.add(handle);
      return handle;
    },
    writeFileSync: (...args: Parameters<typeof real.write>) => {
      if (typeof args[0] === 'number' && open.has(args[0])) written?.();
      real.write(...args);
    },
    closeSync: (handle: number) => {
      open.delete(handle);
      real.close(handle);
    },
  });
  syncBuiltinESMExports();
}

/**
 * What: Makes creating the lock of the original fail with the planned code:
 *   for want of room when its text is written, for anything else when its
 *   file is made.
 * Why: A full disk or a used-up quota cannot be had in a test otherwise. On
 *   such a disk an empty file can still be made.
 * Security/quality: A run that is never refused the lock does not count (see
 *   lockWasRefused), so no test passes because its fault never came.
 */
function refuseLock(plan: Plan): void {
  const { lockFails: code, places } = plan;
  lockStillToFail = code !== undefined;
  if (code === undefined || places.original === undefined) return;
  const refuse = (): never => {
    lockStillToFail = false;
    throw coded(code, join(places.original as string, '.lock'));
  };
  aroundLock(places.original, code === 'ENOSPC' || code === 'EDQUOT' ? { written: refuse } : { made: refuse });
}

/** Fails if the run was to be refused the lock and never was. */
function lockWasRefused(): void {
  if (lockStillToFail) throw new Error('the planned fault of the lock never came');
}

/**
 * What: Holds the run for a signal at a moment after the case was placed (see
 *   "holdLater").
 * Why: Removing much plain text takes long, and until then the usual output
 *   with the fingerprint has not come.
 * Security/quality: "tidying" starts the real removal and does not wait for
 *   it, so it is still under way when the signal comes. Before the marker is
 *   gone nothing is held.
 */
function holdLater(plan: Plan): void {
  const { holdLater: at, places } = plan;
  if (at === undefined || at === 'end') return;
  const placed = (): boolean => existsSync(join(places.target, 'seal.jsonl')) && !existsSync(join(places.target, MARK));
  const { rm, mkdir } = promises;
  Object.assign(promises, {
    rm: async (...args: Parameters<typeof rm>) => {
      const mine = placed() === (at !== 'failed') && dirname(String(args[0])) === tmpdir() && basename(String(args[0])).startsWith('ptp-');
      const gone = rm(...args);
      if (mine && (at === 'tidying' || at === 'failed')) await hold(at);
      await gone;
      if (mine && at === 'tidied') await hold(at);
    },
    mkdir: async (...args: Parameters<typeof mkdir>) => {
      if (at === 'settings' && placed() && args[0] === plan.env['PRINT_TO_PDF_CONFIG_DIR']) await hold(at);
      return mkdir(...args);
    },
  });
  syncBuiltinESMExports();
}

/**
 * What: Makes removing the folder with the plain text fail with the planned
 *   code.
 * Why: A file that another program holds open cannot be had on every system.
 * Security/quality: Replaces the function for this worker or process only;
 *   everything else is removed as usual.
 */
function keepPlain(plan: Plan): void {
  const { plainStays: code } = plan;
  if (code === undefined) return;
  const { rm } = promises;
  const { rmSync } = fs;
  const refuse = (path: string): void => {
    if (dirname(path) === tmpdir() && basename(path).startsWith('ptp-')) throw coded(code, path);
  };
  Object.assign(promises, {
    rm: async (...args: Parameters<typeof rm>) => {
      refuse(String(args[0]));
      return rm(...args);
    },
  });
  Object.assign(fs, {
    rmSync: (...args: Parameters<typeof rmSync>) => {
      refuse(String(args[0]));
      rmSync(...args);
    },
  });
  syncBuiltinESMExports();
}

/**
 * What: Sends this process the signal of Ctrl+C at the moment the new seal of
 *   the original gets its name.
 * Why: What the user is then told about the note must fit what is on disk
 *   once the process has ended.
 * Security/quality: A rename in the background is modelled as what it is
 *   when a process ends: handed to the system and still carried out. So the
 *   result never depends on how fast the computer is.
 */
function signalAtSeal(plan: Plan): void {
  if (plan.signalAtSeal !== true || plan.places.original === undefined) return;
  const seal = join(plan.places.original, 'seal.jsonl');
  const real = { sync: fs.renameSync, later: promises.rename };
  Object.assign(fs, {
    renameSync: (from: string, to: string) => {
      if (to === seal) stopNow('seal');
      real.sync(from, to);
    },
  });
  Object.assign(promises, {
    rename: async (from: string, to: string) => {
      if (to !== seal) return real.later(from, to);
      process.once('exit', () => real.sync(from, to));
      stopNow('seal');
      return stopped();
    },
  });
  syncBuiltinESMExports();
}

/**
 * What: Sends this process the signal of Ctrl+C at the moment the lock of the
 *   original is made: its file is there, its text is not yet.
 * Why: A lock that stays after the signal was dealt with keeps others out of
 *   the case for good.
 * Security/quality: The step goes on and ends, as a quick call does, so the
 *   result never depends on how fast the computer is.
 */
function signalAtLock(plan: Plan): void {
  if (plan.signalAtLock !== true || plan.places.original === undefined) return;
  aroundLock(plan.places.original, { written: () => stopNow('lock') });
}

/**
 * What: Sends this process the signal of Ctrl+C when the seal of the original
 *   is read for the first time after the new case was placed.
 * Why: Until that comparison has ended nobody knows whether something new
 *   came in, and the user must be told so.
 * Security/quality: The run waits for good before the seal is read, so the
 *   comparison is always under way when the signal is dealt with.
 */
function signalComparing(plan: Plan): void {
  const { places } = plan;
  if (plan.signalComparing !== true || places.original === undefined) return;
  const seal = join(places.original, 'seal.jsonl');
  const { readFile: real } = promises;
  Object.assign(promises, {
    readFile: async (...args: Parameters<typeof real>) => {
      if (args[0] === seal && existsSync(join(places.target, 'seal.jsonl')) && !existsSync(join(places.target, MARK))) {
        stopNow('comparing');
        await stopped();
      }
      return real(...args);
    },
  });
  syncBuiltinESMExports();
}

/** The functions of a module as they are now, without what it only computes (test helper). */
const functionsOf = (module: object): Record<string, unknown> => Object.fromEntries(Object.entries(Object.getOwnPropertyDescriptors(module)).filter(([, d]) => typeof d.value === 'function' && d.writable === true).map(([name, d]) => [name, d.value]));
/** The file functions as they were before the first run. */
const UNCHANGED = { sync: functionsOf(fs), later: functionsOf(promises) };

/**
 * What: Prepares this worker or process for one run: its own variables, the
 *   real file functions, no fault left from a run before, and the test's
 *   libraries in place of the slow ones.
 * Why: Loading the tool takes as long as a run itself, so a worker does many
 *   runs, one after the other. Each must begin as if it were the first.
 * Security/quality: Everything a plan can change is set back here, before
 *   the run, whatever became of the last one. A run that ends with an error
 *   of the test itself ends its worker (see place.ts).
 */
async function prepare(plan: Plan): Promise<void> {
  Object.assign(fs, UNCHANGED.sync);
  Object.assign(promises, UNCHANGED.later);
  syncBuiltinESMExports();
  if (!isMainThread) {
    for (const name of Object.keys(process.env)) delete process.env[name];
    Object.assign(process.env, plan.env);
  }
  if (!replacing) {
    replacing = true;
    useTestLibraries('signing', 'shares');
  }
  const { DERIVED, FAULT } = await import('./fastslh.ts');
  FAULT.signing = plan.badSignatures === true ? 'wrong' : 'works';
  FAULT.during = undefined;
  const shares = await import('./badshares.ts');
  shares.FAULT.share = plan.badShare ?? 0;
  shares.SEEN.copy = plan.sharesCopy;
  for (const [seed, key] of plan.derived ?? []) DERIVED.set(seed, key);
}
/** Whether the test's libraries are in place already. */
let replacing = false;

/** Runs the plan (see the module comment). */
export async function follow(plan: Plan): Promise<Report> {
  await prepare(plan);
  const temporary: string[] = [];
  noteTemporary(temporary);
  refuseLock(plan);
  signalAtSeal(plan);
  signalAtLock(plan);
  signalComparing(plan);
  holdLater(plan);
  keepPlain(plan);
  if (plan.macDrive !== undefined) macDrive(plan.macDrive);
  const { DERIVED, FAULT } = await import('./fastslh.ts');
  const { run } = await import('../../src/run.ts');
  const { NODE_MOVE_FS } = await import('../../src/ocflcase.ts');
  // These three are taken over from the system as they are when the tool is
  // loaded; here they are looked up at each call, so a drive that behaves in
  // another way (see drives.ts) counts for the run it is meant for.
  Object.assign(NODE_MOVE_FS, {
    rmSync: (...args: Parameters<MoveFs['rmSync']>) => fs.rmSync(...args),
    rmdirSync: (path: string) => fs.rmdirSync(path),
    unlinkSync: (path: string) => fs.unlinkSync(path),
  });
  const { checkSeal } = await import('../../src/casecrypt.ts');
  const steps: Step[] = [];
  const points: Point[] = [];
  const out: string[] = [];
  const err: string[] = [];
  const { places } = plan;
  // Text goes out at once in a process of its own, so nothing is lost on a signal.
  const say = (list: string[], stream: NodeJS.WriteStream) => (text: string): void => {
    list.push(text);
    if (isMainThread) stream.write(`${text}\n`);
  };
  const pause = async (name: string): Promise<void> => {
    await stopped();
    const work = workFolder(places.target);
    const seal = places.original === undefined ? undefined : textOf(join(places.original, 'seal.jsonl'));
    points.push({
      name,
      after: steps.length,
      look: look(places),
      leaks: filesBelow(places.target).filter((p) => plan.secrets.some((s) => readFileSync(p).includes(s))),
      ...(name === 'place-built' ? { built: work !== undefined && (await checkSeal(work).then((r) => r.ok, () => false)) } : {}),
      ...(seal === undefined ? {} : { seal }),
    });
    for (const { at, act } of plan.acts ?? []) if (at === name) perform(plan, act);
    if (name === plan.noSigningFrom) FAULT.signing = 'fails';
    if (name === plan.signalSigningFrom) FAULT.during = () => stopNow('signing');
    if (name === plan.failPoint) throw coded('EIO', name);
    if (name === plan.holdPoint) await hold(name);
  };
  const numbered = plan.numberedLate === true ? numberedLate(NODE_MOVE_FS) : NODE_MOVE_FS;
  const hooks: RunHooks = { pause, moveFs: countingFs(plan.removesLinks === true ? removingLinks(numbered) : numbered, plan, steps) };
  const code = await run(plan.args, { ...plan.env }, { out: say(out, process.stdout), err: say(err, process.stderr) }, hooks);
  if (plan.holdLater === 'end') await hold('end');
  lockWasRefused();
  return { code, out: out.join('\n'), err: err.join('\n'), steps, points, temporary, derived: [...DERIVED] };
}
