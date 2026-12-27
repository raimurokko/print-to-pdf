/**
 * What: Tests the rarer states around a step that was cut short: a seal with
 *   other line ends, pipes and links in the way, a lock that stays, a case
 *   that was rolled back, and journals that nearly fit.
 * Why: Such states come from other programs, from drives and from people who
 *   put files back. Each of them could hold a command for good, hide a change
 *   or lose what makes the case whole.
 * Security/quality: Every state is made from a real step on a copy. What
 *   could hang runs in a process of its own with a time limit. Only words the
 *   tool already uses are looked for.
 */
import './support/ownhome.ts';
import { arrives, assertUsable, assertWhole, bases, capture, cli, copyOf, crashed, doneOf, doStep, editJournal, forgeLine, type Journal, JOURNAL, KEY_FILE, KEYS, type Kind, KINDS, linesIn, LOCK, lockOfOthers, otherBases, overlay, place, SEAL, sha, signaturesIn, stopsOf, tempsIn, tool, waitingCase, WORDS, writesNewSeal } from './support/journalcase.ts';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { type Fault, type Step, treeOf, watched } from './support/journalfs.ts';

// Loaded only now, so that it gets the fast signing (see support/journalcase.ts).
const { finishStep, lookTwice } = await import('../src/casejournal.ts');

const NO_PIPES_OR_LINKS = process.platform === 'win32' ? 'not on Windows' : false;
/** Rights do not hold back the administrator. */
const NO_RIGHTS = process.platform === 'win32' || process.getuid?.() === 0 ? 'needs rights that hold' : false;
const LANGS = ['de', 'en'] as const;
type Lang = (typeof LANGS)[number];

const PRELIMINARY = /vorläufig|preliminary/u;
const BLOCKS_NOTHING = /Es sperrt nichts|It blocks nothing/u;
const IS_WHOLE = /Die Akte ist heil|The case is whole/u;
const REPLACED = /(?:Beim Beenden ersetzt|Replaced while finishing): (.+)/u;
const FINISHED = /zu Ende geführt|has now been finished/u;

const nonEmpty = (text: string): string[] => text.split('\n').filter((l) => l !== '');
const openPipe = (path: string): void => void execFileSync('mkfifo', [path]);

/**
 * What: Runs a command line in a process of its own; one that takes too long
 *   is ended and fails the test.
 * Why: See support/journalchild.ts.
 * Security/quality: Ended for good, as a process held by a pipe does not
 *   listen to a request.
 */
async function inChild(args: readonly string[]): Promise<{ code: number; text: string }> {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, PRINT_TO_PDF_CONFIG_DIR: place('settings') };
    execFile(process.execPath, [fileURLToPath(new URL('./support/journalchild.ts', import.meta.url)), JSON.stringify([...args, '--lang', 'en', '--no-trusted-list', '--no-timestamp', '--no-device'])], { env, timeout: 15_000, killSignal: 'SIGKILL' }, (error, out, err) => {
      if (error?.killed === true) reject(new Error(`it hangs: ${args.join(' ')}`));
      else resolve({ code: error === null ? 0 : Number(error.code), text: `${out}${err}` });
    });
  });
}

/** Runs jobs side by side and fails with all that went wrong. */
async function together(jobs: ReadonlyArray<readonly [what: string, job: () => Promise<void>]>): Promise<void> {
  const found: string[] = [];
  await Promise.all(jobs.map(async ([what, job]) => job().catch((error: unknown) => void found.push(`${what}: ${(error as Error).message}`))));
  assert.equal(found.length, 0, `${found.length} of ${jobs.length}:\n${found.join('\n')}`);
}

/** Runs something and tells how many seconds it took. */
async function timed<T>(work: () => Promise<T>): Promise<{ value: T; seconds: number }> {
  const from = performance.now();
  const value = await work();
  return { value, seconds: (performance.now() - from) / 1000 };
}

/** Every file, link and folder is as it was. */
const assertSame = (dir: string, before: ReadonlyMap<string, string>, what: string): void => assert.deepEqual([...treeOf(dir)].sort(), [...before].sort(), what);

/** A fault at every step that fits. */
const failing = (which: (s: Step) => boolean, code = 'EIO', at: Fault['at'] = 'before') => ({ fault: (s: Step): Fault | undefined => (which(s) ? { at, code } : undefined) });

/** The new names and staged files of a step. */
const movesOf = async (kind: Kind): Promise<Journal['moves']> => (await doneOf(kind)).journal.moves;

/** A case of that kind whose step is stuck, as its first staged file is missing. */
async function stuck(kind: Kind, placed = 0): Promise<string> {
  const { dir, done } = await waitingCase(kind, placed);
  rmSync(join(dir, (done.journal.moves[placed] as { from: string }).from));
  return dir;
}

describe('a seal with other line ends', () => {
  const FORMS: ReadonlyArray<readonly [what: string, change: (text: string) => string]> = [
    ['an empty line at the start', (t) => `\n${t}`],
    ['an empty line at the end', (t) => `${t}\n`],
    ['no line end at the end', (t) => t.replace(/\n$/u, '')],
  ];
  for (const kind of KINDS) {
    for (const [what, change] of FORMS) {
      it(`${WORDS[kind]}, ${what}: the case is whole and the step succeeds at once`, async () => {
        const dir = copyOf(bases.dirs[kind]);
        const seal = readFileSync(join(dir, SEAL), 'utf8');
        const count = linesIn(dir).length;
        assert.notEqual(change(seal), seal);
        writeFileSync(join(dir, SEAL), change(seal));
        await assertWhole(dir, 'before the step');
        await doStep(kind, dir);
        await assertWhole(dir, 'after the step');
        assert.equal(linesIn(dir).length, count + 1, 'one line more');
        assert.deepEqual(tempsIn(dir), [], 'nothing is left');
      });
    }
  }
});

describe('a pipe in place of a folder', { skip: NO_PIPES_OR_LINKS }, () => {
  it('"signatures" of an unsigned case: a reseal does not hang and succeeds', async () => {
    const dir = copyOf(bases.dirs.unsigned);
    assert.ok(!existsSync(join(dir, 'signatures')));
    openPipe(join(dir, 'signatures'));
    const count = linesIn(dir).length;
    const r = await inChild(['case', 'reseal', dir, '--key-file', KEY_FILE]);
    assert.equal(r.code, 0, r.text);
    assert.equal(linesIn(dir).length, count + 1);
    assert.ok(!existsSync(join(dir, JOURNAL)));
  });

  it('"casekey" of a signed case with the journal of a finished step: a check does not hang and names a missing file', async () => {
    const { done, journal } = await doneOf('reseal');
    const dir = copyOf(done);
    writeFileSync(join(dir, JOURNAL), JSON.stringify({ ...journal, sealText: readFileSync(join(dir, SEAL), 'utf8'), moves: [] }));
    assert.equal((JSON.parse(linesIn(dir).at(-1) as string) as { reason: string }).reason, 'resealed');
    rmSync(join(dir, 'casekey'), { recursive: true });
    openPipe(join(dir, 'casekey'));
    const r = await inChild(['case', 'check', dir]);
    assert.equal(r.code, 1, r.text);
    assert.match(r.text, /casekey\/[\w.-]+: missing or changed/u);
  });
});

describe('a fault around the journal of the run itself', () => {
  for (const kind of KINDS) {
    for (const old of ['of a waiting step', 'of no use'] as const) {
      it(`${WORDS[kind]}, an unreadable journal ${old}: no room for the new journal is told as that, and nothing is left`, { skip: NO_RIGHTS }, async () => {
        const dir = old === 'of no use' ? copyOf(bases.dirs[kind]) : await stuck(kind);
        if (old === 'of no use') writeFileSync(join(dir, JOURNAL), 'x');
        const before = treeOf(dir);
        chmodSync(join(dir, JOURNAL), 0);
        let reached = false;
        const ended = await watched(dir, { fault: (s) => {
          if (s.kind !== 'data' || !s.path.startsWith(`${JOURNAL}.`)) return undefined;
          reached = true;
          return { at: 'empty', code: 'ENOSPC' };
        } }, () => doStep(kind, dir));
        chmodSync(join(dir, JOURNAL), 0o644);
        assert.ok(reached, 'the run got to its own journal');
        assert.equal(ended.error?.code, 'ENOSPC', String(ended.error));
        assert.notEqual(ended.error?.reason, 'step-waiting');
        const allowed = new Map(before);
        // Adding a key makes this folder; staying empty, it harms nothing. A file in it would still show.
        if (kind === 'upgrade' && treeOf(dir).get('signatures') === 'folder') allowed.set('signatures', 'folder');
        assertSame(dir, allowed, 'neither staged files nor a signature are left');
        if (kind !== 'upgrade' || old !== 'of no use') return;
        assert.equal((await tool.checkSeal(dir)).ok, true, 'the case is whole');
        await doStep(kind, dir);
        await assertWhole(dir, 'after the second try');
        assert.equal((await tool.checkSeal(dir)).signature?.state, 'valid', 'now it has its key');
      });
    }
  }

  for (const kind of ['reseal', 'upgrade'] as const) {
    it(`${WORDS[kind]}: putting the waiting signature aside reports a fault although it was done: the signature is back`, async () => {
      const { dir, done } = await waitingCase(kind);
      const missing = (done.journal.moves[0] as { from: string }).from;
      rmSync(join(dir, missing));
      const name = `signatures/${done.seq}.json`;
      const signature = readFileSync(join(dir, name), 'utf8');
      let first = true;
      const ended = await watched(dir, { fault: (s) => {
        if (!first || s.op !== 'rename' || s.path !== name) return undefined;
        first = false;
        return { at: 'after', code: 'EIO' };
      } }, () => doStep(kind, dir));
      assert.ok(!first, 'it was put aside');
      assert.equal(ended.error?.code, 'EIO', String(ended.error));
      assert.deepEqual(signaturesIn(dir), signaturesIn(done.waiting), 'no other signature is there');
      assert.equal(readFileSync(join(dir, name), 'utf8'), signature, 'the waiting signature has its name');
      arrives(done, dir, missing);
      const r = await cli(['case', 'check', dir]);
      assert.equal(r.code, 0, r.text);
      await assertWhole(dir, 'after the check');
      assert.equal(readFileSync(join(dir, SEAL), 'utf8'), done.journal.sealText, 'the waiting step was finished');
    });
  }

  it('the first cause is told, not that of the second try', async () => {
    for (const kind of KINDS) {
      const targets = (await movesOf(kind)).map((m) => m.to);
      const dir = copyOf(bases.dirs[kind]);
      let first = true;
      const ended = await watched(dir, { fault: (s) => {
        if (first && s.op === 'rename' && targets.includes(s.to ?? '')) {
          first = false;
          return { at: 'before', code: 'EIO' };
        }
        return !first && writesNewSeal(s) ? { at: 'empty', code: 'ENOSPC' } : undefined;
      } }, () => doStep(kind, dir));
      assert.equal(ended.error?.reason, 'step-waiting', `${WORDS[kind]}: ${String(ended.error)}`);
      assert.match(ended.error?.message ?? '', /EIO/u);
      assert.doesNotMatch(ended.error?.message ?? '', /ENOSPC/u);
    }
  });
});

describe('waiting for another run', () => {
  /** A signed case with one changed envelope and no journal. */
  const changedCase = async (): Promise<{ dir: string; file: string }> => {
    const dir = copyOf(bases.dirs.reseal);
    const file = ((await movesOf('reseal'))[0] as { to: string }).to;
    writeFileSync(join(dir, file), 'changed by someone');
    return { dir, file };
  };

  for (const journal of [false, true]) {
    it(`is not for the run's own lock that cannot be removed, ${journal ? 'with' : 'without'} a journal`, async () => {
      const { dir, file } = journal ? { dir: await stuck('reseal', 1), file: ((await movesOf('reseal'))[0] as { to: string }).to } : await changedCase();
      let kept = 0;
      const { value, seconds } = await timed(() => watched(dir, { fault: (s) => {
        if (s.path !== LOCK || (s.op !== 'rm' && s.op !== 'unlink' && s.op !== 'rename')) return undefined;
        kept += 1;
        return { at: 'before', code: 'EIO' };
      } }, () => cli(['case', 'check', dir])));
      // Without a journal the check may do without a lock at all.
      if (journal) assert.ok(kept > 0, 'the run had a lock and could not remove it');
      assert.equal(value.value?.code, 1, value.value?.text ?? String(value.error));
      assert.ok(value.value?.text.includes(file), 'the change is named');
      assert.doesNotMatch(value.value?.text ?? '', PRELIMINARY);
      assert.ok(seconds < 3.5, `it does not wait for itself (${seconds} s)`);
    });
  }

  it('is not for a lock that is too old or of a dead process, nor without one', async () => {
    await together((['old', 'dead', 'none'] as const).map((lock) => [lock, async () => {
      const { dir, file } = await changedCase();
      const path = join(dir, LOCK);
      if (lock !== 'none') lockOfOthers(dir);
      if (lock === 'dead') crashed(dir);
      if (lock === 'old') {
        const hourAgo = new Date(Date.now() - 3_600_000);
        writeFileSync(path, JSON.stringify({ ...(JSON.parse(readFileSync(path, 'utf8')) as object), at: hourAgo.toISOString() }));
        utimesSync(path, hourAgo, hourAgo);
      }
      const { value: r, seconds } = await timed(() => cli(['case', 'check', dir]));
      assert.equal(r.code, 1, r.text);
      assert.ok(r.text.includes(file), r.text);
      assert.doesNotMatch(r.text, PRELIMINARY);
      assert.ok(seconds < 3.5, `it does not wait (${seconds} s)`);
    }] as const));
  });

  /**
   * What: A run could not remove its own lock; then the lock of another run
   *   lies at the same path.
   * Why: A run remembers such a lock so that it does not wait for itself. What
   *   counts is whose lock it is, not where it lies.
   * Security/quality: The runs with their own lock left prove that it is
   *   remembered; without them the others would prove nothing.
   */
  it('is for the lock of another run at the path of an own one that could not be removed', { timeout: 60_000 }, async () => {
    const { file } = await changedCase();
    const keepsLock = failing((s) => s.path === LOCK && ['rm', 'unlink', 'rename'].includes(s.op));
    const jobs: Array<readonly [string, () => Promise<void>]> = [];
    // One after the other, as only one run can be watched at a time; the waiting comes later, side by side.
    for (const by of ['a check that finishes a step', 'a capture'] as const) {
      for (const whose of ['its own', 'of another run'] as const) {
        const dir = by === 'a capture' ? copyOf(bases.dirs.reseal) : (await waitingCase('reseal')).dir;
        const loose = await capture(6);
        const ended = await watched(dir, keepsLock, async () => void (by === 'a capture' ? await tool.appendToEncryptedCase(dir, loose, {}) : await cli(['case', 'check', dir])));
        assert.equal(ended.error, undefined, String(ended.error));
        assert.ok(existsSync(join(dir, LOCK)), `${by}: its lock was left`);
        assert.ok(!existsSync(join(dir, JOURNAL)), `${by}: no journal`);
        if (whose === 'of another run') lockOfOthers(dir);
        writeFileSync(join(dir, file), 'changed by someone');
        const lang = by === 'a capture' ? 'de' : 'en';
        jobs.push([`${by}, then the lock ${whose}`, async () => {
          const { value: r, seconds } = await timed(() => cli(['case', 'check', dir], lang));
          assert.equal(r.code, 1, r.text);
          assert.ok(r.text.includes(file), r.text);
          if (whose === 'of another run') {
            assert.match(r.text, PRELIMINARY);
            assert.ok(seconds > 3.5 && seconds < 15, `it waits for the other run (${seconds} s)`);
          } else {
            assert.doesNotMatch(r.text, PRELIMINARY);
            assert.ok(seconds < 3.5, `it does not wait for itself (${seconds} s)`);
          }
        }]);
      }
    }
    await together(jobs);
  });

  it('ends as soon as that run crashes, ends its step, or the newer state is back', async () => {
    const { done } = await doneOf('reseal');
    const { journal } = await doneOf('reseal');
    /** Something that comes while a command waits. */
    const during = async <T>(act: () => void, work: () => Promise<T>): Promise<T> => {
      let came = false;
      const timer = setTimeout(() => {
        act();
        came = true;
      }, 900);
      try {
        const value = await work();
        assert.ok(came, 'the command waited for it');
        return value;
      } finally {
        clearTimeout(timer);
      }
    };
    /** The other run ends its step and gives the case free. */
    const ends = (dir: string): void => {
      overlay(done, dir);
      for (const name of [...journal.moves.map((m) => m.from), JOURNAL, LOCK]) rmSync(join(dir, name), { force: true });
    };
    const half = async (): Promise<string> => {
      const { dir } = await waitingCase('reseal', 1);
      lockOfOthers(dir);
      return dir;
    };
    await together([
      ['it crashes', async () => {
        const dir = await half();
        const r = await during(() => crashed(dir), () => cli(['case', 'check', dir]));
        assert.equal(r.code, 0, r.text);
        await assertWhole(dir, 'afterwards');
      }],
      ['opening looks twice', async () => {
        const dir = await half();
        const made = await during(() => ends(dir), () => tool.openCase(dir, place('opened'), KEYS));
        assert.equal(made.members, 2);
      }],
      ['rekeying looks twice', async () => {
        const dir = await half();
        const target = place('rekeyed');
        await during(() => ends(dir), () => tool.rekeyCase(dir, target, KEYS, { recipients: [], passphrase: 'another long passphrase for this' }));
        await assertWhole(target, 'the new case');
      }],
      ['a state older than the remembered one', async () => {
        const { dir, newer, settings } = await rolledBack();
        lockOfOthers(dir);
        const r = await during(() => {
          overlay(newer, dir);
          rmSync(join(dir, LOCK));
        }, () => cli(['case', 'check', dir], 'en', undefined, settings));
        assert.equal(r.code, 0, r.text);
      }],
    ]);
  });
});

/**
 * What: A signed case in the state before its last capture, while this device
 *   remembers the newer state.
 * Why: Someone put back a backup, or syncing is not done yet.
 * Security/quality: The state is remembered by the real command; both folders
 *   are whole in themselves.
 */
async function rolledBack(): Promise<{ dir: string; newer: string; settings: string }> {
  const settings = place('settings');
  const dir = copyOf(bases.dirs.reseal);
  await tool.appendToEncryptedCase(dir, await capture(6), {});
  const signed = await cli(['case', 'sign', dir, '--key-file', KEY_FILE], 'en', undefined, settings);
  assert.equal(signed.code, 0, signed.text);
  const newer = copyOf(dir);
  rmSync(dir, { recursive: true });
  cpSync(bases.dirs.reseal, dir, { recursive: true });
  return { dir, newer, settings };
}

describe('a case in another state than this device remembers, with a journal in it', () => {
  it('that was rolled back is not called whole, and the journal not harmless', async () => {
    for (const lang of LANGS) {
      const { dir, settings } = await rolledBack();
      const plain = await cli(['case', 'check', dir], lang, undefined, settings);
      assert.equal(plain.code, 1, 'without a journal');
      rmSync(dir, { recursive: true });
      renameSync(await stuck('reseal'), dir);
      const r = await cli(['case', 'check', dir], lang, undefined, settings);
      assert.equal(r.code, 1, r.text);
      assert.ok(r.text.includes(JOURNAL), 'the journal is named');
      assert.doesNotMatch(r.text, BLOCKS_NOTHING);
      assert.doesNotMatch(r.text, IS_WHOLE);
    }
  });

  it('that is another case at the same place is not called whole either', async () => {
    const others = await otherBases();
    const { dir, settings } = await rolledBack();
    for (const kind of KINDS) {
      const from = copyOf(others.dirs[kind]);
      const keys = { caseKeys: [others.caseKey] };
      const { stops } = await stopsOf(from, () => (kind === 'upgrade' ? tool.signCase(from, keys, undefined, process.env, undefined, true) : tool.resealCase(from, keys)));
      const waiting = (stops.find((s) => existsSync(join(s.dir, JOURNAL))) as { dir: string }).dir;
      rmSync(join(waiting, LOCK), { force: true });
      rmSync(join(waiting, (JSON.parse(readFileSync(join(waiting, JOURNAL), 'utf8')) as Journal).moves[0]?.from as string));
      rmSync(dir, { recursive: true, force: true });
      renameSync(waiting, dir);
      for (const lang of LANGS) {
        const r = await cli(['case', 'check', dir], lang, undefined, settings);
        assert.equal(r.code, 1, `${WORDS[kind]}: ${r.text}`);
        assert.ok(r.text.includes(JOURNAL), 'the journal is named');
        assert.doesNotMatch(r.text, BLOCKS_NOTHING, WORDS[kind]);
        assert.doesNotMatch(r.text, IS_WHOLE, WORDS[kind]);
      }
    }
  });
});

describe('what a check says', () => {
  it('never shows raw text of a broken seal line', async () => {
    const hidden = 'hidden words';
    for (const kind of KINDS) {
      const { dir, done } = await waitingCase(kind);
      const spoil = (text: string): string => {
        const lines = nonEmpty(text);
        lines[1] = `\u001b[8m${hidden}`;
        return `${lines.join('\n')}\n`;
      };
      const seal = spoil(readFileSync(join(dir, SEAL), 'utf8'));
      writeFileSync(join(dir, SEAL), seal);
      editJournal(dir, (j) => ({ ...j, baseSha256: sha(seal), sealText: spoil(done.journal.sealText) }));
      for (const lang of LANGS) {
        const r = await cli(['case', 'check', dir], lang);
        assert.equal(r.code, 1, r.text);
        assert.ok(existsSync(join(dir, JOURNAL)), 'the journal is still there');
        assert.ok(r.text.includes(JOURNAL), r.text);
        assert.ok(!r.text.includes(hidden), `${WORDS[kind]}: ${JSON.stringify(r.text)}`);
        assert.doesNotMatch(r.text, /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/u, WORDS[kind]);
      }
    }
  });

  it('names a changed case.json', async () => {
    const { dir } = await waitingCase('reseal');
    writeFileSync(join(dir, 'case.json'), JSON.stringify({ ...(JSON.parse(readFileSync(join(dir, 'case.json'), 'utf8')) as object), title: 'Other' }));
    for (const lang of LANGS) {
      const r = await cli(['case', 'check', dir], lang);
      assert.equal(r.code, 1);
      assert.match(r.text, /case\.json/u);
    }
  });
});

describe('files that were replaced', () => {
  /** A waiting reseal in which both envelopes were changed by someone. */
  async function bothChanged(): Promise<{ dir: string; first: string; second: string }> {
    const { dir, done } = await waitingCase('reseal');
    const [first, second] = done.journal.moves.map((m) => m.to) as [string, string];
    for (const name of [first, second]) writeFileSync(join(dir, name), 'changed by someone');
    return { dir, first, second };
  }
  const named = (text: string): string => REPLACED.exec(text)?.[1] ?? '';

  it('are named although the step stops at the next one: that file, and no other', async () => {
    const { dir, first, second } = await bothChanged();
    const fault = failing((s) => s.op === 'rename' && s.to === second);
    const ended = await watched(dir, fault, () => finishStep(dir));
    assert.equal(ended.value?.outcome, 'waiting', String(ended.error));
    assert.deepEqual(ended.value?.replaced, [first]);
    for (const lang of LANGS) {
      const again = await bothChanged();
      const r = await watched(again.dir, fault, () => cli(['case', 'check', again.dir], lang));
      assert.equal(r.value?.code, 1, r.value?.text);
      assert.ok(named(r.value?.text ?? '').includes(first), r.value?.text);
      assert.ok(!named(r.value?.text ?? '').includes(second), named(r.value?.text ?? ''));
    }
  });

  /**
   * What: The new name fails while the whole case folder is gone, as when a
   *   drive is pulled out; then the folder is back.
   * Why: "The staged file is not there" then does not mean that it got its new
   *   name.
   * Security/quality: The report must not claim that a changed file was
   *   replaced while it still lies there.
   */
  it('are not named if the folder was gone when the new name failed', async () => {
    for (const back of ['before the next step', 'after the run'] as const) {
      const { dir, first } = await bothChanged();
      const away = `${dir}-away`;
      let state: 'there' | 'gone' | 'back' = 'there';
      const comesBack = (): void => {
        if (state === 'gone') renameSync(away, dir);
        state = 'back';
      };
      const ended = await watched(dir, {
        before: () => {
          if (state === 'gone' && back === 'before the next step') comesBack();
        },
        fault: (s) => {
          if (state !== 'there' || s.op !== 'rename' || s.to !== first) return undefined;
          renameSync(dir, away);
          state = 'gone';
          return { at: 'before', code: 'EIO' };
        },
      }, () => finishStep(dir));
      assert.notEqual(state, 'there', 'the folder was gone');
      comesBack();
      assert.equal(ended.value?.outcome, 'waiting', `${back}: ${String(ended.error)}`);
      assert.equal(readFileSync(join(dir, first), 'utf8'), 'changed by someone', `${back}: the changed file is still there`);
      assert.deepEqual(ended.value?.replaced ?? [], [], back);
    }
  });

  it('are named if the new name reports a fault although it was given', async () => {
    const { dir, first } = await bothChanged();
    const ended = await watched(dir, failing((s) => s.op === 'rename' && s.to === first, 'EIO', 'after'), () => finishStep(dir));
    assert.notEqual(readFileSync(join(dir, first), 'utf8'), 'changed by someone', 'it was replaced');
    assert.ok(ended.value?.replaced?.includes(first), `${JSON.stringify(ended.value)} ${String(ended.error)}`);
  });

  it('are not named if the step stops before the first one', async () => {
    const faults = [failing(writesNewSeal, 'ENOSPC', 'empty'), failing((s) => s.op === 'rename' && s.to?.startsWith('keys/') === true)];
    for (const fault of faults) {
      const { dir } = await bothChanged();
      const ended = await watched(dir, fault, () => finishStep(dir));
      assert.equal(ended.value?.outcome, 'waiting', String(ended.error));
      assert.deepEqual(ended.value?.replaced ?? [], []);
      const r = await watched(dir, fault, () => cli(['case', 'check', dir]));
      assert.equal(r.value?.code, 1, r.value?.text);
      assert.doesNotMatch(r.value?.text ?? '', REPLACED);
    }
  });

  it('are named if only the second try of the same command succeeds', async () => {
    const once = (second: string): ReturnType<typeof failing> => {
      let left = 1;
      return failing((s) => s.op === 'rename' && s.to === second && left-- > 0);
    };
    const direct = await bothChanged();
    const seen = await watched(direct.dir, once(direct.second), () => lookTwice(direct.dir, () => tool.checkSeal(direct.dir), (s) => s.ok));
    assert.equal(seen.value?.seen.ok, true, String(seen.error));
    assert.deepEqual([...(seen.value?.step.replaced ?? [])].sort(), [direct.first, direct.second].sort());
    for (const lang of LANGS) {
      const { dir, first, second } = await bothChanged();
      const r = await watched(dir, once(second), () => cli(['case', 'check', dir], lang));
      assert.equal(r.value?.code, 0, r.value?.text);
      for (const name of [first, second]) assert.ok(named(r.value?.text ?? '').includes(name), `${name}: ${r.value?.text ?? ''}`);
    }
  });

  it('are named although only the second look finds the case whole', async () => {
    const { dir, done } = await waitingCase('reseal');
    const file = (done.journal.moves[0] as { to: string }).to;
    writeFileSync(join(dir, file), 'changed by someone');
    // A file the step does not touch is wrong until it was read once.
    const good = readFileSync(join(dir, 'info.age'));
    writeFileSync(join(dir, 'info.age'), 'not here yet');
    let [finished, back] = [false, false];
    const r = await watched(dir, { after: (s) => {
      if ((s.op === 'rm' || s.op === 'unlink') && s.path === JOURNAL) finished = true;
      if (!finished || back || s.path !== 'info.age' || !['read', 'readFile'].includes(s.op)) return;
      back = true;
      writeFileSync(join(dir, 'info.age'), good);
    } }, () => cli(['case', 'check', dir]));
    assert.ok(finished && back, 'the first look found the case wrong');
    assert.equal(r.value?.code, 0, r.value?.text);
    assert.match(r.value?.text ?? '', FINISHED);
    assert.ok(named(r.value?.text ?? '').includes(file), r.value?.text);
  });

  it('include case.json if it named another signing key before', async () => {
    for (const key of [false, true]) {
      const { dir } = await waitingCase('upgrade');
      const file = join(dir, 'case.json');
      if (key) {
        const info = JSON.parse(readFileSync(file, 'utf8')) as { encrypted: Record<string, unknown> };
        info.encrypted['signing'] = { alg: 'slh-dsa-sha2-128s', publicKey: tool.newSigningKey().publicKey };
        writeFileSync(file, `${JSON.stringify(info, null, 2)}\n`);
      }
      const report = await finishStep(dir);
      assert.equal(report.outcome, 'finished', JSON.stringify(report));
      assert.deepEqual(report.replaced ?? [], key ? ['case.json'] : []);
    }
  });

  /**
   * What: Adding a signing key replaces case.json; anything but the missing key
   *   that differed in the old one makes the file named.
   * Why: The step itself only adds the key, so any other difference was made by
   *   someone else and is gone once the step has ended.
   * Security/quality: A change must not vanish without a word, and an untouched
   *   file must not raise an alarm.
   */
  it('include case.json if anything else in it was changed while a new signing key waits', async () => {
    type Info = Record<string, unknown> & { encrypted: Record<string, unknown> };
    const changes: ReadonlyArray<readonly [what: string, change: ((info: Info) => void) | undefined]> = [
      ['nothing', undefined],
      ['a new field', (info) => void (info['title'] = 'Other')],
      ['another value', (info) => void (info['createdAt'] = '2001-01-01T00:00:00+01:00')],
      ['a new field next to the place of the key', (info) => void (info.encrypted['note'] = 'Other')],
    ];
    for (const [what, change] of changes) {
      const make = async (): Promise<string> => {
        const { dir } = await waitingCase('upgrade');
        const file = join(dir, 'case.json');
        const info = JSON.parse(readFileSync(file, 'utf8')) as Info;
        assert.ok(!('signing' in info.encrypted), 'the key is not there yet');
        change?.(info);
        if (change !== undefined) writeFileSync(file, `${JSON.stringify(info, null, 2)}\n`);
        return dir;
      };
      const report = await finishStep(await make());
      assert.equal(report.outcome, 'finished', `${what}: ${JSON.stringify(report)}`);
      assert.deepEqual(report.replaced ?? [], change === undefined ? [] : ['case.json'], what);
      for (const lang of LANGS) {
        const r = await cli(['case', 'check', await make()], lang);
        assert.equal(r.code, 0, `${what}: ${r.text}`);
        assert.match(r.text, FINISHED, what);
        if (change === undefined) assert.doesNotMatch(r.text, REPLACED);
        else assert.match(named(r.text), /case\.json/u, `${what}: ${r.text}`);
      }
    }
  });
});

describe('a journal that nearly fits', () => {
  it('with a new line that does not follow the last one is dropped, and the case stays whole', async () => {
    const { dir } = await waitingCase('unsigned');
    editJournal(dir, (j) => {
      const lines = nonEmpty(j.sealText);
      const { sha256: _old, ...body } = JSON.parse(lines.pop() as string) as Record<string, unknown>;
      body['prev'] = sha('another line');
      return { ...j, sealText: `${[...lines, JSON.stringify({ ...body, sha256: sha(JSON.stringify(body)) })].join('\n')}\n` };
    });
    const seal = readFileSync(join(dir, SEAL), 'utf8');
    assert.equal(await tool.finishInterrupted(dir), 'dropped');
    assert.equal(readFileSync(join(dir, SEAL), 'utf8'), seal);
    await assertWhole(dir, 'afterwards');
    await assertUsable(dir, 'afterwards');
  });

  it('of a reseal that wants to replace case.json, too, is dropped and never finished', async () => {
    for (const kind of ['reseal', 'unsigned'] as const) {
      const { dir } = await waitingCase(kind);
      const [info, seal] = [readFileSync(join(dir, 'case.json'), 'utf8'), readFileSync(join(dir, SEAL), 'utf8')];
      const other = JSON.stringify({ ...(JSON.parse(info) as object), title: 'Other' });
      const from = `case.json.${randomUUID()}.tmp`;
      writeFileSync(join(dir, from), other);
      editJournal(dir, (j) => ({ ...j, moves: [...j.moves, { from, to: 'case.json', sha256: sha(other) }] }));
      assert.equal(await tool.finishInterrupted(dir), 'dropped', WORDS[kind]);
      assert.equal(readFileSync(join(dir, 'case.json'), 'utf8'), info);
      assert.equal(readFileSync(join(dir, SEAL), 'utf8'), seal);
      await assertWhole(dir, WORDS[kind]);
    }
  });

  it('whose staged file or folder is a link waits, and nothing gets a new name', { skip: NO_PIPES_OR_LINKS }, async () => {
    for (const kind of KINDS) {
      for (const link of ['a staged file', 'the folder "keys"'] as const) {
        const { dir, done } = await waitingCase(kind);
        const move = done.journal.moves.find((m) => m.to.startsWith('keys/')) as { from: string };
        const name = link === 'a staged file' ? move.from : 'keys';
        const outside = place('outside');
        renameSync(join(dir, name), outside);
        symlinkSync(outside, join(dir, name));
        const state = (): unknown => [[...treeOf(dir)], lstatSync(outside).isDirectory() ? [...treeOf(outside)] : readFileSync(outside, 'utf8')];
        const before = state();
        for (const time of [1, 2]) {
          const ended = await watched(dir, {}, () => tool.finishInterrupted(dir));
          assert.equal(ended.value, 'waiting', `${WORDS[kind]}, ${link}, run ${time}`);
          assert.ok(!ended.steps.some((s) => s.op === 'rename' && done.journal.moves.some((m) => m.to === s.to)), 'nothing is put in place');
          assert.deepEqual(state(), before, `${WORDS[kind]}, ${link}, run ${time}`);
        }
      }
    }
  });
});

describe('the next step of a key holder or a capture', () => {
  it('finishes the waiting step by itself', async () => {
    for (const kind of KINDS) {
      for (const [what, step] of [['a capture', async (dir: string) => tool.appendToEncryptedCase(dir, await capture(8), {})], ['a reseal', async (dir: string) => tool.resealCase(dir, KEYS)]] as const) {
        const { dir, done } = await waitingCase(kind, 1);
        await step(dir);
        const words = `${WORDS[kind]}, then ${what}`;
        const lines = linesIn(dir);
        const old = nonEmpty(done.journal.sealText);
        assert.deepEqual(lines.slice(0, old.length), old, `${words}: the waiting step came first`);
        // After a reseal every file opens with the case key, so a second one has nothing to do.
        if (what === 'a capture' || kind === 'upgrade') assert.ok(lines.length > old.length, `${words}: and then the new one`);
        await assertWhole(dir, words);
        assert.deepEqual(tempsIn(dir), [], words);
      }
    }
  });
});

describe('a destroyed case with an outdated journal', () => {
  for (const kind of ['reseal', 'unsigned'] as const) {
    it(`${WORDS[kind]}: the journal is dropped, unless the destruction is not signed as it should be`, async () => {
      const { journal, waiting } = await doneOf(kind);
      const dir = copyOf(bases.dirs[kind]);
      await tool.destroyCase(dir, KEYS, { confirm: bases.caseId });
      assert.ok((await tool.checkSeal(dir)).destroyed !== undefined);
      const number = linesIn(dir).length;
      for (const spoilt of kind === 'reseal' ? [false, true] : [false]) {
        const at = copyOf(dir);
        if (spoilt) {
          const file = join(at, `signatures/${number}.json`);
          const text = readFileSync(file, 'utf8');
          writeFileSync(file, text.replace(/"signature":"(.)/u, (_all, c: string) => `"signature":"${c === 'A' ? 'B' : 'A'}`));
          assert.notEqual(readFileSync(file, 'utf8'), text);
        }
        for (const name of [JOURNAL, ...journal.moves.map((m) => m.from)]) {
          mkdirSync(join(at, name, '..'), { recursive: true });
          cpSync(join(waiting, name), join(at, name));
        }
        const before = treeOf(at);
        const outcome = await tool.finishInterrupted(at);
        if (spoilt) {
          assert.equal(outcome, 'waiting');
          assertSame(at, before, 'nothing is deleted');
        } else {
          assert.equal(outcome, 'dropped');
          assert.ok(!existsSync(join(at, JOURNAL)));
          assert.deepEqual(tempsIn(at), []);
          assert.deepEqual(linesIn(at), linesIn(dir), 'the seal is as it was');
        }
      }
    });
  }
});
