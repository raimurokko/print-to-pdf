/**
 * What: A process that makes folders, registers them with the tool's own
 *   clean-up, says "ready", waits for a stop signal, and at its end prints
 *   an account of what the clean-up did (see stopplain.ts).
 * Why: The clean-up ends its process. Removals that fail for a moment depend
 *   on the system and on chance, so they are brought about here.
 * Security/quality: Test fixture only, never part of the tool. It replaces
 *   functions of node:fs in this process alone, and only for the folders of
 *   its plan; the tool needs no setting that a user could reach.
 */
import fs from 'node:fs';
import promises from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { dirname, join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { onSignal, removeOnSignal, removePlain } from '../../src/cleanup.ts';
import { type Account, type Folder, pathOf, type Plan } from './stopplain.ts';

const plan = JSON.parse(process.argv[2] as string) as Plan;
const byPath = new Map<string, Folder>(plan.folders.map((f) => [pathOf(plan.dir, f), f]));
const order: string[] = [];
const told: Array<Account['told'][number]> = [];
const tries: Record<string, number> = {};
/** What takes back each registration. */
const forgets = new Map<string, () => void>();
const firstTry = new Map<string, number>();
let begun: number | undefined;
let underWay = 0;
let underWayAtSignal = 0;
/** Set to 1 once the clean-up has begun, for the thread that keeps a folder busy. */
const signalled = new Int32Array(new SharedArrayBuffer(4));

/** An error as the system gives it (test helper). */
const coded = (code: string, path: string): Error => Object.assign(new Error(`${code}: planned, ${path}`), { code, path });

/** The real functions, kept before any is replaced. */
const real = { rmSync: fs.rmSync, rmdirSync: fs.rmdirSync, lstatSync: fs.lstatSync, lstat: promises.lstat, rm: promises.rm };

/**
 * What: Counts a try to remove a folder of the plan and says whether the
 *   real removal may go on; throws if this try is to fail.
 * Why: One place decides, whichever function the clean-up removes it with.
 * Security/quality: The further signals go out at the second try, thus
 *   certainly while the clean-up repeats, on a computer of any speed.
 */
function mayRemove(path: string): boolean {
  const folder = byPath.get(path);
  if (folder === undefined) return true;
  const n = (tries[folder.name] ?? 0) + 1;
  tries[folder.name] = n;
  const now = performance.now();
  if (n === 1) {
    order.push(`try ${folder.name}`);
    firstTry.set(path, now);
  }
  if (n === 2) for (const signal of plan.further ?? []) process.kill(process.pid, signal);
  const { refuse } = folder;
  if (refuse === undefined) return true;
  if (n === 1 && refuse.slowMs !== undefined) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, refuse.slowMs);
  if (refuse.vanishes === true) real.rmSync(path, { recursive: true, force: true });
  else if (refuse.tries !== undefined ? n > refuse.tries : refuse.forMs !== undefined && now - (firstTry.get(path) ?? now) >= refuse.forMs) return true;
  if (refuse.code !== undefined) throw coded(refuse.code, path);
  return false;
}

/** Fails a look at a folder of the plan if it is to fail. */
function mayLook(path: string): void {
  const code = byPath.get(path)?.lookFails;
  if (code !== undefined) throw coded(code, path);
}

/**
 * What: Puts the planned failures in the place of the functions of node:fs.
 * Why: See the module comment.
 * Security/quality: A removal in the background of a folder that refuses
 *   either fails or stays under way for good, as planned; every folder
 *   without a planned failure is really removed.
 */
function replaceFunctions(): void {
  Object.assign(fs, {
    rmSync: (...args: Parameters<typeof fs.rmSync>) => {
      if (mayRemove(String(args[0]))) real.rmSync(...args);
    },
    rmdirSync: (...args: Parameters<typeof fs.rmdirSync>) => {
      if (mayRemove(String(args[0]))) real.rmdirSync(...args);
    },
    lstatSync: (...args: Parameters<typeof fs.lstatSync>) => {
      mayLook(String(args[0]));
      return real.lstatSync(...args);
    },
  });
  Object.assign(promises, {
    lstat: async (...args: Parameters<typeof promises.lstat>) => {
      mayLook(String(args[0]));
      return real.lstat(...args);
    },
    rm: async (...args: Parameters<typeof promises.rm>) => {
      const folder = byPath.get(String(args[0]));
      if (folder?.removal === 'failed') throw coded('EBUSY', String(args[0]));
      if (folder?.refuse !== undefined) return new Promise<void>(() => undefined);
      return real.rm(...args);
    },
  });
  syncBuiltinESMExports();
}

/** Notes that a folder stays, and fails itself if planned. */
const stays = (folder: Folder) => (path: string, error: unknown): void => {
  order.push(`told ${folder.name}`);
  told.push({ folder: byPath.get(path)?.name ?? path, code: (error as NodeJS.ErrnoException | undefined)?.code ?? null, isError: error instanceof Error });
  if (folder.stays === 'throws') throw new Error('planned: cannot be told');
};

/** Makes a folder with its files, one part of them in a folder of its own. */
function make(folder: Folder): void {
  const path = pathOf(plan.dir, folder);
  if (folder.before === 'never made') return;
  fs.mkdirSync(join(path, 'inside'), { recursive: true });
  for (let i = 0; i < (folder.files ?? 2); i += 1) fs.writeFileSync(join(path, i % 2 === 0 ? 'inside' : '.', `f${i}`), 'plain');
}

/**
 * What: Starts a thread that keeps putting new files into a folder.
 * Why: So the system itself refuses to remove it, without a function being
 *   replaced; the clean-up blocks the main thread, not this one.
 * Security/quality: It never makes the folder itself, so one that is gone
 *   stays gone, and it ends by itself.
 */
async function keepBusy(folder: Folder, ms: number): Promise<void> {
  const code = `
    const { workerData: { path, ms, signalled }, parentPort } = require('node:worker_threads');
    const { writeFileSync } = require('node:fs');
    let end = Infinity;
    for (let i = 0; performance.now() < end; i += 1) {
      if (end === Infinity && Atomics.load(signalled, 0) === 1) end = performance.now() + ms;
      try { writeFileSync(path + '/busy' + (i % 500), 'plain'); } catch { if (end !== Infinity) break; }
      if (i === 0) parentPort.postMessage('begun');
    }`;
  const worker = new Worker(code, { eval: true, workerData: { path: pathOf(plan.dir, folder), ms, signalled } });
  await new Promise((resolve) => worker.once('message', resolve));
}

for (const folder of plan.folders) make(folder);
replaceFunctions();
if (plan.platform !== undefined) Object.defineProperty(process, 'platform', { value: plan.platform });
for (const folder of plan.folders) {
  const path = pathOf(plan.dir, folder);
  const tell = folder.stays === 'nobody' ? undefined : stays(folder);
  const forget = removeOnSignal(path, tell);
  forgets.set(path, forget);
  if (folder.before === 'gone') real.rmSync(path, { recursive: true });
  if (folder.before === 'forgotten') forget();
  if (folder.locked === 'inside') fs.chmodSync(join(path, 'inside'), 0o500);
  if (folder.locked === 'above') fs.chmodSync(dirname(path), 0o000);
  if (folder.busyMs !== undefined) await keepBusy(folder, folder.busyMs);
  if (folder.removal === 'failed') await removePlain(path, forget, tell);
}
// Registered last and still first to run: steps go before folders.
onSignal(() => {
  begun = performance.now();
  underWayAtSignal = underWay;
  Atomics.store(signalled, 0, 1);
});
for (const step of plan.steps ?? []) {
  onSignal(() => {
    order.push(`step ${step}`);
    if (step === 'throws') throw new Error('planned: a step fails');
  });
}
process.on('exit', () => {
  const account: Account = { order, told, tries, ms: Math.round(performance.now() - (begun ?? Number.NaN)), underWay: underWayAtSignal };
  fs.writeSync(1, `${JSON.stringify(account)}\n`);
});
setInterval(() => undefined, 1000);
for (const folder of plan.folders.filter((f) => f.removal === 'under way')) {
  const path = pathOf(plan.dir, folder);
  underWay += 1;
  void removePlain(path, forgets.get(path) as () => void, stays(folder)).then(() => (underWay -= 1));
}
fs.writeSync(1, 'ready\n');
