/**
 * What: Child process for the tests of a version cut short: adds a version
 *   with the files of a folder and, at the step it is told, says "at step" on standard
 *   output and waits for good.
 * Why: A process that is killed runs no clean-up, which an error thrown in
 *   the test's own process cannot show.
 * Security/quality: Test fixture only, never part of the tool. Ends by itself
 *   if the step is never reached.
 */
import './ownhome.ts';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { addVersion } from '../../src/ocfl.ts';
import type { KillAt } from './cutshort.ts';

const plan = JSON.parse(process.argv[2] ?? '') as KillAt;

/** addVersion with the steps the tests can hook into. */
const withSteps = addVersion as unknown as (root: string, id: string, files: ReadonlyMap<string, Uint8Array>, now: Date, staging: string, expectHead: undefined, steps: Readonly<Record<string, () => Promise<void>>>) => Promise<unknown>;

/** Says that the step is reached, and stays there until the parent ends the process. */
async function stay(): Promise<void> {
  process.stdout.write('at step\n');
  setInterval(() => undefined, 1000);
  await new Promise(() => undefined);
}

const files = new Map<string, Uint8Array>();
for (const e of await readdir(plan.content, { recursive: true, withFileTypes: true })) {
  if (!e.isFile()) continue;
  const file = join(e.parentPath, e.name);
  files.set(relative(plan.content, file).split(sep).join('/'), new Uint8Array(await readFile(file)));
}
await withSteps(plan.root, plan.id, files, new Date(plan.now), plan.staging, undefined, plan.step === 'done' ? {} : { [plan.step]: stay });
if (plan.step === 'done') await stay();
