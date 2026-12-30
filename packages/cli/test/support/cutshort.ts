/**
 * What: Puts a stored object into the state of a run cut short while it
 *   added a version: by killing a real run, or by hand.
 * Why: Many commands are tested on the same states. Making them by hand is
 *   quick; the tests compare them with what a killed run leaves.
 * Security/quality: Test fixture only. Changes only the two files at the top
 *   of the object, and never a version.
 */
import { OWN_HOME } from './ownhome.ts';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync } from 'node:fs';
import { readdir, readFile, rm, utimes, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

/** What the killed run adds, and where it is killed. */
export interface KillAt {
  readonly root: string;
  readonly id: string;
  readonly staging: string;
  /** Folder with the files the version gets, below their logical paths. */
  readonly content: string;
  /** Time of the version, ISO 8601. */
  readonly now: string;
  readonly step: 'folderMade' | 'declared' | 'moved' | 'inventoryPlaced' | 'done';
}

/**
 * What: Makes the one lock in a staging folder look two minutes old.
 * Why: The lock of a run that was ended counts as left behind after a
 *   minute; no test should wait that long.
 * Security/quality: Changes only its time; fails if there is not exactly one.
 */
export async function ageLock(staging: string): Promise<void> {
  const locks = (await readdir(staging)).filter((n) => n.startsWith('lock-'));
  assert.equal(locks.length, 1, 'the step runs under the lock');
  const past = new Date(Date.now() - 120_000);
  await utimes(join(staging, locks[0] as string), past, past);
}

/**
 * What: The environment of a process that is ended for good: the one of this
 *   process, with a new folder for temporary files below the home folder of
 *   the test file.
 * Why: Such a process cannot tidy up. Its own empty home folder would stay in
 *   the folder for temporary files of the system.
 * Security/quality: The new folder goes with the home folder when the test
 *   file ends. Windows reads TEMP and TMP, the other systems TMPDIR.
 */
function endedEnv(): NodeJS.ProcessEnv {
  const temp = mkdtempSync(join(OWN_HOME, 'ended-'));
  return { ...process.env, TMPDIR: temp, TEMP: temp, TMP: temp };
}

/**
 * What: Adds a version in a process of its own and kills that at the step.
 *   The lock it leaves is made to look old, unless it is to stay fresh. After
 *   the last step, "done", the version is complete and the lock is free.
 * Why: Only a run that was really ended shows what stays behind.
 * Security/quality: Fails if the step was not reached or not under the lock.
 *   On Windows the process is ended at once, too.
 */
export async function killedAt(plan: KillAt, lock: 'old' | 'fresh' = 'old'): Promise<void> {
  const child = spawn(process.execPath, [join(import.meta.dirname, 'digest-child.ts'), JSON.stringify(plan)], { stdio: ['ignore', 'pipe', 'inherit'], env: endedEnv() });
  let said = '';
  child.stdout.setEncoding('utf8').on('data', (t: string) => {
    said += t;
    if (said.includes('at step')) child.kill('SIGKILL');
  });
  await once(child, 'close');
  assert.equal(said, 'at step\n', 'the run was at the step when it was killed');
  if (lock === 'old' && plan.step !== 'done') await ageLock(plan.staging);
}

/** Which of the two files at the top are still the old ones. */
export type Begun = 'inventory and hash old' | 'hash old';

/**
 * What: Takes a whole object back to the state before its last version was
 *   finished. For a first version, "old" means that the file is missing.
 * Why: See the module comment.
 * Security/quality: The old files are the ones the version before holds.
 */
export async function cutBack(object: string, begun: Begun): Promise<void> {
  const versions = (await readdir(object)).filter((n) => /^v\d+$/u.test(n)).length;
  for (const name of begun === 'hash old' ? ['inventory.json.sha256'] : ['inventory.json', 'inventory.json.sha256']) {
    if (versions === 1) await rm(join(object, name));
    else await writeFile(join(object, name), await readFile(join(object, `v${versions - 1}`, name)));
  }
}

/**
 * What: Runs a command line on a case in a process of its own, which ends
 *   itself right after the rename whose new name, below the case, fits "to".
 *   The locks it leaves are made to look old.
 * Why: Shows what a user's own command leaves when the power goes.
 * Security/quality: Fails if that rename never came. No network and no
 *   device key; the settings are the ones of the new process.
 */
export async function cutCommand(dir: string, args: readonly string[], to: RegExp): Promise<void> {
  const plan = { dir, to: to.source, args: [...args, '--lang', 'en', '--no-timestamp', '--no-trusted-list', '--no-device'] };
  const child = spawn(process.execPath, [join(import.meta.dirname, 'cut-child.ts'), JSON.stringify(plan)], { stdio: ['ignore', 'pipe', 'inherit'], env: endedEnv() });
  let said = '';
  child.stdout.setEncoding('utf8').on('data', (t: string) => void (said += t));
  await once(child, 'close');
  assert.equal(said, 'at step\n', 'the command came to the step');
  await ageLock(join(dir, '.ptp-staging'));
}
