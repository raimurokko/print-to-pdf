/**
 * What: Loaded before the tool's own entry point: puts a stand-in in the
 *   place of the browser, brings about planned failures of the file system,
 *   and holds the run at a planned step (see stopvalidator.ts).
 * Why: Everything else is the real command with its real order of steps. A
 *   full disk, a folder that cannot be removed and the moment of a signal
 *   depend on the system and on chance, so they are brought about here.
 * Security/quality: Test fixture only, never part of the tool, which needs
 *   no setting a user could reach. Functions of node:fs are replaced in this
 *   process alone; removing and writing fail only in the validator's folders.
 *   No handler for signals is installed, as that would change what is tested.
 */
import fs from 'node:fs';
import promises from 'node:fs/promises';
import { registerHooks, syncBuiltinESMExports } from 'node:module';
import { basename, dirname, join } from 'node:path';
import type { Plan } from './stopvalidator.ts';

const plan = JSON.parse(process.env['PTP_TEST_PLAN'] as string) as Plan;
const { hold } = plan;
const PREFIX = 'ptp-verapdf-';
/** The real functions, kept before any is replaced. */
const real = { rmSync: fs.rmSync, existsSync: fs.existsSync, mkdtemp: promises.mkdtemp, rm: promises.rm, readFile: promises.readFile, writeFile: promises.writeFile, open: promises.open };

/** An error as the system gives it (test helper). */
const coded = (code: string, path: string): Error => Object.assign(new Error(`${code}: planned, ${path}`), { code, path });
/** Whether a path is a folder made for the validator. */
const isPlain = (path: string): boolean => basename(path).startsWith(PREFIX);

/** Says that the run is held, and waits until it may go on. */
async function held(): Promise<void> {
  fs.writeFileSync(join(plan.marks, 'held'), '');
  while (!real.existsSync(join(plan.marks, 'go'))) await new Promise((go) => setTimeout(go, 20));
}

let found = false;
/** Holds the run if this step is the planned one. */
async function step(what: string): Promise<void> {
  if (found || hold === undefined || !('file' in hold) || !new RegExp(hold.file, 'u').test(what)) return;
  found = true;
  await held();
}

/**
 * What: Whether a file is opened only to be read.
 * Why: The tool reads some files by their path and others through an open
 *   file; to a test both are "read <name>".
 * Security/quality: The two lowest bits of a number tell reading from
 *   writing, whatever other flags are set. Opening to write is never taken
 *   for reading, so a run is not held at the wrong moment.
 */
const onlyReads = (flags: unknown): boolean => (typeof flags === 'number' ? (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR)) === 0 : flags === undefined || flags === 'r' || flags === 'rs');

let loads = 0;
/** What the stand-in for the browser calls when a page is loaded. */
export async function pageLoads(): Promise<void> {
  loads += 1;
  if (hold !== undefined && 'load' in hold && loads === hold.load) await held();
}

/** Where the process id of the browser is noted. */
export const BROWSER_MARK = join(plan.marks, 'browser');
export const REAL_CHROME = plan.browser === 'chrome';

let ending = false;
Object.assign(fs, {
  rmSync: (...args: Parameters<typeof fs.rmSync>) => {
    if (isPlain(String(args[0]))) {
      ending = true;
      if (plan.keep !== undefined) throw coded(plan.keep, String(args[0]));
    }
    real.rmSync(...args);
  },
});
Object.assign(promises, {
  mkdtemp: async (...args: Parameters<typeof promises.mkdtemp>) => {
    const path = String(await real.mkdtemp(...args));
    if (isPlain(path)) fs.appendFileSync(join(plan.marks, 'made'), `${path}\n`);
    return path;
  },
  rm: async (...args: Parameters<typeof promises.rm>) => {
    if (isPlain(String(args[0]))) {
      if (hold !== undefined && 'removing' in hold) await held();
      if (plan.keep !== undefined) throw coded(plan.keep, String(args[0]));
    }
    return real.rm(...args);
  },
  readFile: async (...args: Parameters<typeof promises.readFile>) => {
    await step(`read ${basename(String(args[0]))}`);
    return real.readFile(...args);
  },
  // The one step of a file read through its handle: what is done with the
  // handle afterwards is not told of again.
  open: async (...args: Parameters<typeof promises.open>) => {
    if (onlyReads(args[1])) await step(`read ${basename(String(args[0]))}`);
    return real.open(...args);
  },
  writeFile: async (...args: Parameters<typeof promises.writeFile>) => {
    const path = String(args[0]);
    await step(`write ${basename(path)}`);
    if (isPlain(dirname(path)) && (plan.full !== undefined || (hold !== undefined && 'writing' in hold))) {
      const data = args[1] as Uint8Array;
      await real.writeFile(path, data.subarray(0, Math.ceil(data.length / 2)));
      // A failed write names no path, unlike a failed removal.
      if (plan.full !== undefined) throw Object.assign(new Error(`${plan.full}: planned, write`), { code: plan.full });
      await held();
    }
    return real.writeFile(...args);
  },
});
syncBuiltinESMExports();

// What: Once a signal's clean-up removes a folder, what is written through
//   the stream is lost; writing directly to the file descriptor still works.
// Why: The process ends right after, and a stream may not get its text out.
//   Whether it does depends on the system and on who reads.
// Security/quality: Only a synchronous removal sets this, which a run
//   without a signal never does.
const usual = process.stderr.write.bind(process.stderr);
process.stderr.write = ((...args: Parameters<typeof usual>) => (ending ? true : usual(...args))) as typeof process.stderr.write;

const browserUrl = new URL('./stopvalidator-browser.ts', import.meta.url).href;
registerHooks({
  resolve: (specifier, context, next) => next(specifier === './browser.ts' && /\/src\/(?:run|casereport)\.ts$/u.test(context.parentURL ?? '') ? browserUrl : specifier, context),
});
