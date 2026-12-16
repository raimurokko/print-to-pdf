/**
 * What: Tests that the lock of an encrypted case never blocks a new try for
 *   long: it goes on a stop signal, and a lock of a process that no longer
 *   runs on this computer is taken over at once; any other lock refuses.
 * Why: A lock left behind made every later step say "another run is
 *   changing this case" for 15 minutes, which was not true.
 * Security/quality: Temporary folders only; child processes for signals;
 *   a lock of a live process, or of another computer, is never taken over.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { lstat, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { withCaseLock } from '../src/casejournal.ts';

let root = '';
const CHILD = join(import.meta.dirname, 'support', 'lock-child.ts');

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

const refused = (e: unknown): boolean => /another run is changing this case/u.test((e as Error).message);

describe('the lock of an encrypted case', () => {
  it('is given free when its run is stopped by a signal', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const dir = await folder('signal');
    const child = spawn(process.execPath, [CHILD, dir], { stdio: ['ignore', 'pipe', 'pipe'] });
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('the child did not take the lock')), 60_000);
      child.stdout.on('data', (d: Buffer) => {
        if (d.toString().includes('at lock')) {
          clearTimeout(timer);
          resolve();
        }
      });
    });
    assert.ok(await lstat(join(dir, '.lock')).then(() => true, () => false), 'the child holds the lock');
    const code = await new Promise<number | null>((resolve) => {
      child.on('exit', (c) => resolve(c));
      child.kill('SIGINT');
    });
    assert.equal(code, 130);
    assert.equal(await lstat(join(dir, '.lock')).then(() => true, () => false), false, 'no lock left');
    assert.equal(await withCaseLock(dir, async () => 'ok'), 'ok');
  });

  it('is taken over at once when it names this computer and a process that has ended', async () => {
    const dir = await folder('dead');
    await lockOf(dir, await deadPid(), hostname());
    assert.equal(await withCaseLock(dir, async () => 'ok'), 'ok');
  });

  it('refuses a lock of a running process, of another computer, or without a computer name', async () => {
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
});
