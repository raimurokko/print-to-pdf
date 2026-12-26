/**
 * What: Tests that the lock of an encrypted case never blocks a new try for
 *   long and never goes while another run holds it: it goes on a stop
 *   signal only while it is still this run's own, a lock of a process that
 *   no longer runs on this computer is taken over at once, and any other
 *   lock (a live process, also one of another user; another computer; an
 *   unreadable lock) is taken over only after 15 minutes. The refusal
 *   says so in plain words (German and English) without blaming the case.
 * Why: A lock left behind made every later step say "another run is
 *   changing this case" for 15 minutes, which was not true; a garbled lock
 *   even blocked the case for good; and giving free or taking over a lock
 *   that another run holds would let two runs change the case at once.
 * Security/quality: Temporary folders only; child processes for signals,
 *   each with a time limit and always ended, so a fault makes a test fail
 *   instead of hang.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { type ChildProcessWithoutNullStreams, spawn } from 'node:child_process';
import { lstat, mkdir, mkdtemp, readFile, rm, utimes, writeFile } from 'node:fs/promises';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { withCaseLock } from '../src/casejournal.ts';
import { CryptError } from '../src/caseformat.ts';
import { cliMessages } from '../src/messages.ts';

let root = '';
const CHILD = join(import.meta.dirname, 'support', 'lock-child.ts');

/** Time limit for each test with a child process, so a fault fails it. */
const CHILD_TEST = { timeout: 60_000 } as const;
/** Time limit for one wait on a child process (below the test's limit). */
const CHILD_WAIT_MS = 30_000;
const NO_SIGNALS = process.platform === 'win32' ? 'no catchable stop signals on Windows' : false;

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-lock-'));
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** A new, empty case folder (test helper). */
async function folder(name: string): Promise<string> {
  const d = join(root, name);
  await rm(d, { recursive: true, force: true });
  await mkdir(d);
  return d;
}

/** The number of a process that has just ended (test helper). */
async function deadPid(): Promise<number> {
  const child = spawn(process.execPath, ['-e', '']);
  const pid = child.pid as number;
  await new Promise((resolve) => child.on('exit', resolve));
  return pid;
}

/** Writes a lock as another run would (test helper). */
async function lockOf(dir: string, pid: number, host: string): Promise<void> {
  await writeFile(join(dir, '.lock'), `${JSON.stringify({ pid, host, at: new Date().toISOString() })}\n`);
}

/** Whether the case folder holds a lock file (test helper). */
const hasLock = (dir: string): Promise<boolean> => lstat(join(dir, '.lock')).then(() => true, () => false);

/**
 * What: Starts a child process that takes the lock of a case folder and
 *   waits until it says it holds it (test helper).
 * Why: Stop signals can only be tested in a process of their own.
 * Security/quality: The wait has a time limit and also ends when the child
 *   ends early, so a fault fails the test instead of hanging it; callers
 *   kill the child in `finally`.
 */
async function holdLock(dir: string, mode = 'work'): Promise<ChildProcessWithoutNullStreams> {
  const child = spawn(process.execPath, [CHILD, dir, mode], { stdio: ['pipe', 'pipe', 'pipe'] });
  try {
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('the child did not take the lock in time')), CHILD_WAIT_MS);
      child.once('exit', (c) => {
        clearTimeout(timer);
        reject(new Error(`the child ended early (exit code ${String(c)})`));
      });
      child.stdout.on('data', (d: Buffer) => {
        if (d.toString().includes('at lock')) {
          clearTimeout(timer);
          resolve();
        }
      });
    });
  } catch (error) {
    child.kill('SIGKILL');
    throw error;
  }
  return child;
}

/**
 * What: Sends a stop signal to a child and returns its exit code (test
 *   helper).
 * Why: The lock must be handled before the child ends.
 * Security/quality: Gives up after a time limit, so a child that ignores
 *   the signal fails the test instead of hanging it.
 */
async function stop(child: ChildProcessWithoutNullStreams, signal: NodeJS.Signals): Promise<number | null> {
  return new Promise<number | null>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`the child did not end after ${signal}`)), CHILD_WAIT_MS);
    child.once('exit', (c) => {
      clearTimeout(timer);
      resolve(c);
    });
    child.kill(signal);
  });
}

/**
 * What: Tells whether an error is the refusal for a lock another run may
 *   still hold (test helper).
 * Why: The refusal has its own reason, so the message never blames the
 *   case for a lock.
 * Security/quality: Checks the reason, not the wording, so a change of the
 *   text cannot hide a wrong reason.
 */
const refused = (e: unknown): boolean => e instanceof CryptError && e.reason === 'locked';

/** Sets the change time of the lock to 20 minutes ago, past the 15-minute limit (test helper). */
async function makeOld(dir: string): Promise<void> {
  const old = new Date(Date.now() - 20 * 60 * 1000);
  await utimes(join(dir, '.lock'), old, old);
}

describe('the lock of an encrypted case', () => {
  it('is refused with a message in plain words that does not blame the case', async () => {
    const dir = await folder('message');
    await lockOf(dir, 1, `${hostname()}-elsewhere`);
    const error = await withCaseLock(dir, async () => 'ok').then(() => undefined, (e: unknown) => e);
    assert.ok(refused(error), 'refused because of the lock');
    const { reason, message } = error as CryptError;
    const de = cliMessages('de').cryptProblem(reason, message);
    const en = cliMessages('en').cryptProblem(reason, message);
    for (const text of [de, en]) {
      assert.doesNotMatch(text, /nicht unversehrt|not intact|another run is changing/u, text);
      assert.match(text, /\.lock/u, text);
      assert.match(text, /15/u, text);
    }
    assert.match(de, /anderer Lauf ändert die Akte gerade/u);
    assert.match(de, /gleich noch einmal/u);
    assert.match(de, /sofort, wenn sie von diesem Rechner und einem beendeten Prozess stammt/u);
    assert.match(en, /Another run is changing the case right now/u);
    assert.match(en, /try again in a moment/u);
    assert.match(en, /at once if it comes from this computer and a process that has ended/u);
  });

  it('is given free when its run is stopped by a signal', { ...CHILD_TEST, skip: NO_SIGNALS }, async () => {
    const dir = await folder('signal');
    const child = await holdLock(dir);
    try {
      assert.ok(await hasLock(dir), 'the child holds the lock');
      assert.equal(await stop(child, 'SIGINT'), 130);
      assert.equal(await hasLock(dir), false, 'no lock left');
      assert.equal(await withCaseLock(dir, async () => 'ok'), 'ok');
    } finally {
      child.kill('SIGKILL');
    }
  });

  it('is given free by a signal also while the run still waits to free it', { ...CHILD_TEST, skip: NO_SIGNALS }, async () => {
    const dir = await folder('signal-freeing');
    const child = await holdLock(dir, 'freeing');
    try {
      assert.ok(await hasLock(dir), 'the lock is still there');
      assert.equal(await stop(child, 'SIGINT'), 130);
      assert.equal(await hasLock(dir), false, 'no lock left');
    } finally {
      child.kill('SIGKILL');
    }
  });

  for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]] as const) {
    it(`is not given free on ${signal} once another run has taken it over`, { ...CHILD_TEST, skip: NO_SIGNALS }, async () => {
      const dir = await folder(`taken-over-${signal}`);
      const child = await holdLock(dir);
      try {
        const foreign = `${JSON.stringify({ pid: 424242, host: `${hostname()}-other-run`, at: new Date().toISOString() })}\n`;
        await writeFile(join(dir, '.lock'), foreign);
        assert.equal(await stop(child, signal), code);
        assert.equal(await readFile(join(dir, '.lock'), 'utf8').catch(() => 'gone'), foreign, 'the other run keeps its lock');
      } finally {
        child.kill('SIGKILL');
      }
    });
  }

  it('is taken over at once when it names this computer and a process that has ended', CHILD_TEST, async () => {
    const dir = await folder('dead');
    await lockOf(dir, await deadPid(), hostname());
    assert.equal(await withCaseLock(dir, async () => 'ok'), 'ok');
  });

  it('refuses a lock of a running process, of another computer, or without a computer name', CHILD_TEST, async () => {
    const live = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)']);
    try {
      const running = await folder('running');
      await lockOf(running, live.pid as number, hostname());
      await assert.rejects(withCaseLock(running, async () => 'ok'), refused);
      const other = await folder('other-host');
      await lockOf(other, await deadPid(), `${hostname()}-elsewhere`);
      await assert.rejects(withCaseLock(other, async () => 'ok'), refused);
      const old = await folder('no-host');
      await writeFile(join(old, '.lock'), `${JSON.stringify({ pid: await deadPid(), at: new Date().toISOString() })}\n`);
      await assert.rejects(withCaseLock(old, async () => 'ok'), refused);
    } finally {
      live.kill('SIGKILL');
    }
  });

  // PID 1 (launchd or init) runs as root, so asking it as a normal user
  // fails with EPERM: it exists, it is only not ours to ask.
  it('refuses a fresh lock of a running process of another user', { skip: process.platform === 'win32' ? 'no process 1 owned by root on Windows' : process.getuid?.() === 0 ? 'root may ask every process' : false }, async () => {
    const dir = await folder('other-user');
    await lockOf(dir, 1, hostname());
    await assert.rejects(withCaseLock(dir, async () => 'ok'), refused);
    assert.ok(await hasLock(dir), 'the lock stays');
  });

  // A crash while the lock was written can leave it empty, cut short or
  // garbled; such a lock must neither block the case for good nor blame it.
  for (const [name, text] of [['empty', ''], ['cut short', '{"pid":123'], ['garbled', 'not json']] as const) {
    it(`refuses a fresh lock that is ${name}, with the usual message`, async () => {
      const dir = await folder(`fresh-${name}`);
      await writeFile(join(dir, '.lock'), text);
      await assert.rejects(withCaseLock(dir, async () => 'ok'), refused);
      assert.equal(await readFile(join(dir, '.lock'), 'utf8'), text, 'the lock stays as it was');
    });

    it(`takes over a lock that is ${name} once it is older than 15 minutes`, async () => {
      const dir = await folder(`old-${name}`);
      await writeFile(join(dir, '.lock'), text);
      await makeOld(dir);
      assert.equal(await withCaseLock(dir, async () => 'ok'), 'ok');
      assert.equal(await hasLock(dir), false, 'no lock left');
    });
  }
});
