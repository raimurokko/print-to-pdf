/**
 * What: Tests what happens to a case with a journal in it: whole or half
 *   changed, with parts missing, wrong, forged or changed meanwhile, and
 *   with another step begun on top.
 * Why: A journal must neither get lost while its step is half done, nor
 *   block a whole case, nor help someone who only may write into the folder.
 * Security/quality: Every state is made from a real step, on a copy in a
 *   folder for temporary files. "Nothing is deleted" compares every file.
 */
import './support/ownhome.ts';
import { arrives, assertUsable, assertWhole, assertWholeButWaiting, bases, capture, captureOfOthers, cli, copyOf, doneOf, doSameStep, doStep, editJournal, forgeLine, JOURNAL, KEYS, type Kind, KINDS, linesIn, LOCK, place, SEAL, sha, signaturesIn, signedByStranger, stopsOf, strangersKey, tempsIn, tool, waitingCase, WORDS, writesNewSeal } from './support/journalcase.ts';
import assert from 'node:assert/strict';
import { closeSync, constants, cpSync, existsSync, lstatSync, mkdirSync, openSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { type Fault, type Plan, plainName, type Step, treeOf, watched } from './support/journalfs.ts';

const NO_LINKS = process.platform === 'win32' ? 'links need extra rights on Windows' : false;
const NO_PIPES = process.platform === 'win32' ? 'no named pipes on Windows' : false;
/** Both kinds whose step is a reseal. */
const RESEALS: readonly Kind[] = ['reseal', 'unsigned'];

/** Fails if a folder is not exactly as it was; names what differs. */
function assertSame(dir: string, before: ReadonlyMap<string, string>, what: string): void {
  const now = treeOf(dir);
  const gone = [...before.keys()].filter((n) => !now.has(n));
  const added = [...now.keys()].filter((n) => !before.has(n));
  const changed = [...before].filter(([n, mark]) => now.has(n) && now.get(n) !== mark).map(([n]) => n);
  assert.deepEqual({ gone, added, changed }, { gone: [], added: [], changed: [] }, what);
}

/** The next run cannot finish the step, and leaves every file as it is; asked twice. */
async function assertLeftAlone(dir: string, what: string): Promise<void> {
  const before = treeOf(dir);
  for (const time of [1, 2]) {
    const outcome = await tool.finishInterrupted(dir);
    assertSame(dir, before, `${what}, run ${time}`);
    assert.equal(outcome, 'waiting', `${what}, run ${time}`);
  }
}

/** The next run finishes the step: the case is whole and has the step's seal line. */
async function assertFinishes(dir: string, sealText: string, what: string): Promise<void> {
  assert.equal(await tool.finishInterrupted(dir), 'finished', what);
  await assertWhole(dir, what);
  assert.ok(readFileSync(join(dir, SEAL), 'utf8').startsWith(sealText), `${what}: the step is in the seal`);
  assert.deepEqual(tempsIn(dir), [], `${what}: nothing is left`);
}

/** No space for the steps that fit. */
const noRoomFor = (which: (step: Step) => boolean) => (step: Step): Fault | undefined => (which(step) ? { at: step.kind === 'data' ? 'empty' : 'before', code: 'ENOSPC' } : undefined);

/** Whether a step writes a staged file, a signature or a journal of the run's own. */
const OWN: ReadonlyArray<readonly [what: string, fits: (step: Step) => boolean]> = [
  ['a staged file', (s) => s.kind === 'data' && /^(?:keys|casekey)\/.+\.tmp$/u.test(s.path)],
  ['the signature', (s) => s.kind === 'data' && /^signatures\/.+\.tmp$/u.test(s.path)],
  ['the journal', (s) => s.kind === 'data' && /^seal\.pending\.json\..+\.tmp$/u.test(s.path)],
];

describe('a whole case with a journal that cannot be finished', () => {
  for (const kind of KINDS) {
    for (const missing of kind === 'unsigned' ? (['staged file'] as const) : (['staged file', 'signature'] as const)) {
      it(`${WORDS[kind]}, ${missing} missing: nothing is deleted, the case stays whole`, async () => {
        const { dir, done } = await waitingCase(kind);
        rmSync(join(dir, missing === 'signature' ? `signatures/${done.seq}.json` : (done.journal.moves[0] as { from: string }).from));
        await assertLeftAlone(dir, 'the next run');
        await assertWholeButWaiting(dir, 'the case');
      });

      it(`${WORDS[kind]}, ${missing} missing: the step is finished once the file is there`, async () => {
        const { dir, done } = await waitingCase(kind);
        const name = missing === 'signature' ? `signatures/${done.seq}.json` : (done.journal.moves[0] as { from: string }).from;
        rmSync(join(dir, name));
        await tool.finishInterrupted(dir);
        arrives(done, dir, name);
        await assertFinishes(dir, done.journal.sealText, 'once it is there');
      });
    }
  }

  for (const kind of RESEALS) {
    it(`${WORDS[kind]}: captures go on, and then the outdated journal goes, even if the missing file comes back`, async () => {
      for (const back of [false, true]) {
        const { dir, done } = await waitingCase(kind);
        const name = (done.journal.moves[0] as { from: string }).from;
        rmSync(join(dir, name));
        await tool.appendToEncryptedCase(dir, await capture(5), {});
        const seal = readFileSync(join(dir, SEAL), 'utf8');
        if (back) arrives(done, dir, name);
        await tool.finishInterrupted(dir);
        await assertWhole(dir, 'after the capture');
        assert.equal(readFileSync(join(dir, SEAL), 'utf8'), seal, 'nothing old was put in place');
        assert.deepEqual(tempsIn(dir), [], 'the staged files are gone');
        await assertUsable(dir, 'afterwards');
      }
    });
  }

  it('adding a signing key: a capture goes in, the journal stays, and the same command puts it right', async () => {
    const { dir, done } = await waitingCase('upgrade');
    rmSync(join(dir, (done.journal.moves[0] as { from: string }).from));
    await tool.appendToEncryptedCase(dir, await capture(5), {});
    const before = treeOf(dir);
    assert.equal(await tool.finishInterrupted(dir), 'waiting');
    assertSame(dir, before, 'nothing is deleted');
    await doStep('upgrade', dir);
    await assertWhole(dir, 'after the command was repeated');
    assert.deepEqual(tempsIn(dir), []);
    await assertUsable(dir, 'afterwards');
  });

  it('a check without a fault ends with success, and its staged files are not called added from outside', async () => {
    const { dir, done } = await waitingCase('reseal');
    rmSync(join(dir, (done.journal.moves[0] as { from: string }).from));
    const staged = (done.journal.moves[1] as { from: string }).from;
    writeFileSync(join(dir, 'keys', 'stray.json'), '{}');
    const r = await cli(['case', 'check', dir]);
    assert.equal(r.code, 0, r.text);
    const outside = r.text.split('\n').filter((l) => l.includes('added from outside')).join('\n');
    assert.ok(outside.includes('keys/stray.json'), 'a strange file is named');
    assert.ok(!outside.includes(staged), 'a staged file is not');
    assert.deepEqual((await tool.checkSeal(dir)).unlisted, ['keys/stray.json']);
  });

  it('a journal that cannot be read counts as waiting, not as missing', async () => {
    const { dir, done } = await waitingCase('reseal');
    const before = treeOf(dir);
    const unreadable: Plan = { fault: (s) => (s.path === JOURNAL && (s.op === 'readFile' || s.op === 'open') ? { at: 'before', code: 'EACCES' } : undefined) };
    assert.equal((await watched(dir, unreadable, () => tool.finishInterrupted(dir))).value, 'waiting');
    assertSame(dir, before, 'nothing is deleted');
    const added = await watched(dir, unreadable, async () => tool.appendToEncryptedCase(dir, await capture(5), {}));
    assert.equal(added.error, undefined, 'a capture goes in');
    assert.ok(done.seq > 0 && existsSync(join(dir, JOURNAL)));
  });
});

describe('a step that was cut short between its files', () => {
  for (const kind of KINDS) {
    it(`${WORDS[kind]}: the seal is new and the files are old: they are put in place`, async () => {
      const { dir, done } = await waitingCase(kind);
      writeFileSync(join(dir, SEAL), done.journal.sealText);
      await assertFinishes(dir, done.journal.sealText, 'the next run');
      await assertUsable(dir, 'afterwards');
    });

    it(`${WORDS[kind]}: the seal is new, a capture followed, and one file is old: it is put in place`, async () => {
      const { journal, done, waiting } = await doneOf(kind);
      const later = copyOf(done);
      await tool.appendToEncryptedCase(later, await capture(6), {});
      for (const m of journal.moves) {
        const dir = copyOf(later);
        cpSync(join(waiting, JOURNAL), join(dir, JOURNAL));
        cpSync(join(waiting, m.from), join(dir, m.from));
        if (existsSync(join(waiting, m.to))) cpSync(join(waiting, m.to), join(dir, m.to));
        else rmSync(join(dir, m.to));
        const seal = readFileSync(join(dir, SEAL), 'utf8');
        await assertFinishes(dir, journal.sealText, plainName(m.to));
        assert.equal(readFileSync(join(dir, SEAL), 'utf8'), seal, 'the capture stays in the seal');
      }
    });

    it(`${WORDS[kind]}: a file is new and a wrong staged one lies next to it: the new one stays`, async () => {
      const { dir, done } = await waitingCase(kind);
      for (const m of done.journal.moves) {
        cpSync(join(dir, m.from), join(dir, m.to));
        writeFileSync(join(dir, m.from), 'cut off');
      }
      await assertFinishes(dir, done.journal.sealText, 'the next run');
      for (const m of done.journal.moves) assert.equal(sha(readFileSync(join(dir, m.to))), m.sha256, plainName(m.to));
    });

    it(`${WORDS[kind]}: a seal that is one line short deletes nothing`, async () => {
      for (const placed of [0, 1]) {
        const { dir, done } = await waitingCase(kind, placed);
        writeFileSync(join(dir, SEAL), `${linesIn(dir).slice(0, -1).join('\n')}\n`);
        await assertLeftAlone(dir, `${placed} replaced`);
        arrives(done, dir, SEAL);
        await assertFinishes(dir, done.journal.sealText, 'with the right seal');
      }
    });

    it(`${WORDS[kind]}: half done, with a wrong seal, no seal or a journal cut off, nothing is deleted`, async () => {
      const others = await captureOfOthers(kind);
      const harms: ReadonlyArray<readonly [what: string, file: string, harm: (dir: string) => void]> = [
        ['a line of someone else', SEAL, (dir) => void others(dir)],
        ['only zero bytes', SEAL, (dir) => writeFileSync(join(dir, SEAL), Buffer.alloc(readFileSync(join(dir, SEAL)).length))],
        ['no seal', SEAL, (dir) => rmSync(join(dir, SEAL))],
        ['a journal cut off', JOURNAL, (dir) => writeFileSync(join(dir, JOURNAL), readFileSync(join(dir, JOURNAL)).subarray(0, 300))],
        ['a journal of zero bytes', JOURNAL, (dir) => writeFileSync(join(dir, JOURNAL), Buffer.alloc(300))],
      ];
      for (const [what, file, harm] of harms) {
        const { dir, done } = await waitingCase(kind, 1);
        harm(dir);
        await assertLeftAlone(dir, what);
        arrives(done, dir, file);
        await assertFinishes(dir, done.journal.sealText, `${what}, then the right file`);
      }
    });
  }

  it('a file that is newer than the journal is never replaced by its staged one', async () => {
    const { done, waiting, journal } = await doneOf('unsigned');
    const dir = copyOf(done);
    const m = journal.moves[0] as { from: string; to: string };
    const newer = '{"newer":true}\n';
    const lines = linesIn(dir);
    const files = { ...(JSON.parse(lines[lines.length - 1] as string) as { files: Record<string, string> }).files, [m.to]: sha(newer) };
    writeFileSync(join(dir, m.to), newer);
    writeFileSync(join(dir, SEAL), `${[...lines, forgeLine(lines, { files })].join('\n')}\n`);
    for (const name of [JOURNAL, m.from]) cpSync(join(waiting, name), join(dir, name));
    await tool.finishInterrupted(dir);
    assert.equal(readFileSync(join(dir, m.to), 'utf8'), newer);
    await assertWhole(dir, 'the next run');
  });

  it('a file that changes again before the seal gets its name keeps the step waiting', async () => {
    for (const kind of KINDS) {
      const { dir, done } = await waitingCase(kind);
      const last = done.journal.moves[done.journal.moves.length - 1] as { to: string };
      const seal = readFileSync(join(dir, SEAL), 'utf8');
      const ended = await watched(dir, { after: (s) => {
        if (s.op === 'rename' && s.to === last.to) writeFileSync(join(dir, last.to), 'changed by someone else');
      } }, () => tool.finishInterrupted(dir));
      assert.equal(ended.value, 'waiting', WORDS[kind]);
      assert.equal(readFileSync(join(dir, SEAL), 'utf8'), seal, `${WORDS[kind]}: the seal stays the old one`);
      assert.ok(existsSync(join(dir, JOURNAL)));
      cpSync(join(done.done, last.to), join(dir, last.to));
      await assertFinishes(dir, done.journal.sealText, `${WORDS[kind]}, with the right file`);
    }
  });

  it('without room for the new seal no file is replaced', async () => {
    for (const kind of KINDS) {
      const { dir, done } = await waitingCase(kind);
      const before = treeOf(dir);
      assert.equal((await watched(dir, { fault: noRoomFor(writesNewSeal) }, () => tool.finishInterrupted(dir))).value, 'waiting', WORDS[kind]);
      assertSame(dir, before, WORDS[kind]);
      await assertFinishes(dir, done.journal.sealText, WORDS[kind]);
    }
  });
});

describe('a case that someone else changes meanwhile', () => {
  /** What the new capture must find afterwards: its lines, and no line of the step. */
  const assertKept = (dir: string, lines: readonly string[]): void => assert.deepEqual(linesIn(dir).slice(-2), lines, 'the lines of the others stay the last ones');

  for (const kind of KINDS) {
    it(`${WORDS[kind]}: a capture that comes before the first file is replaced stops the run itself`, async () => {
      const others = await captureOfOthers(kind);
      const dir = copyOf(bases.dirs[kind]);
      const { journal } = await doneOf(kind);
      let lines: string[] = [];
      const ended = await watched(dir, { after: (s) => {
        if (lines.length === 0 && writesNewSeal(s)) lines = others(dir);
      } }, () => doStep(kind, dir));
      assert.equal(lines.length, 2, 'the capture came');
      assertKept(dir, lines);
      assert.equal(ended.error?.reason, 'step-waiting', String(ended.error));
      assert.match(ended.error?.message ?? '', /changed-meanwhile/u);
      const old = treeOf(bases.dirs[kind]);
      const now = treeOf(dir);
      for (const m of journal.moves) assert.equal(now.get(m.to), old.get(m.to), `${plainName(m.to)} is the old one`);
      assert.ok(now.has(JOURNAL), 'the journal stays');
      assert.deepEqual(tempsIn(dir).filter((n) => n.startsWith(SEAL)), [], 'its own new seal is gone');
      assert.equal(tempsIn(dir).length, journal.moves.length, 'the staged files stay');
      await tool.finishInterrupted(dir);
      if (kind === 'upgrade') await doStep(kind, dir);
      await assertWhole(dir, 'afterwards');
      assert.ok(linesIn(dir).includes(lines[1] as string), 'the capture is still there');
    });

    it(`${WORDS[kind]}: a capture that comes after the last file was replaced stops the run itself`, async () => {
      const others = await captureOfOthers(kind);
      const dir = copyOf(bases.dirs[kind]);
      const { journal } = await doneOf(kind);
      const last = journal.moves[journal.moves.length - 1] as { to: string };
      let lines: string[] = [];
      const ended = await watched(dir, { after: (s) => {
        if (lines.length === 0 && s.op === 'rename' && s.to === last.to) lines = others(dir);
      } }, () => doStep(kind, dir));
      assert.equal(lines.length, 2, 'the capture came');
      assertKept(dir, lines);
      assert.equal(ended.error?.reason, 'step-waiting', String(ended.error));
      assert.match(ended.error?.message ?? '', /changed-meanwhile/u);
      await assertLeftAlone(dir, 'the next run');
      assertKept(dir, lines);
      cpSync(join(bases.dirs[kind], SEAL), join(dir, SEAL));
      assert.equal(await tool.finishInterrupted(dir), 'finished', 'with the right seal');
      await assertWhole(dir, 'with the right seal');
    });

    it(`${WORDS[kind]}: a capture that comes while the next run finishes the step stops that, too`, async () => {
      const others = await captureOfOthers(kind);
      for (const moment of ['before the first', 'after the last'] as const) {
        const { dir, done } = await waitingCase(kind);
        const last = done.journal.moves[done.journal.moves.length - 1] as { to: string };
        let lines: string[] = [];
        const ended = await watched(dir, { after: (s) => {
          if (lines.length === 0 && (moment === 'before the first' ? writesNewSeal(s) : s.op === 'rename' && s.to === last.to)) lines = others(dir);
        } }, () => tool.finishInterrupted(dir));
        assert.equal(lines.length, 2, 'the capture came');
        assertKept(dir, lines);
        assert.equal(ended.value, 'waiting', moment);
        assert.ok(existsSync(join(dir, JOURNAL)), 'the journal stays');
        if (moment === 'before the first') {
          const now = treeOf(dir);
          const old = treeOf(done.waiting);
          for (const m of done.journal.moves) assert.equal(now.get(m.to), old.get(m.to), `${plainName(m.to)} is the old one`);
        }
      }
    });

    it(`${WORDS[kind]}: a good journal of someone else in the place of the run's own is never taken for its own`, async () => {
      // The same step in another copy of the case, stopped with its journal in place.
      const { waiting, journal, seq } = await doneOf(kind);
      const base = treeOf(bases.dirs[kind]);
      const foreign = [...treeOf(waiting)].filter(([n, mark]) => mark !== 'folder' && base.get(n) !== mark);
      const signature = `signatures/${seq}.json`;
      assert.deepEqual(foreign.map(([n]) => n).sort(), [JOURNAL, ...journal.moves.map((move) => move.from), ...(kind === 'unsigned' ? [] : [signature])].sort(), 'the journal, its staged files and its signature');
      const readsBack = (s: Step): boolean => s.path === JOURNAL && (s.op === 'open' || s.op === 'readFile');
      for (const moment of ['right after the new name', 'right before it is read back'] as const) {
        const dir = copyOf(bases.dirs[kind]);
        let named = 0;
        let came = 0;
        let own: string | undefined;
        const arrive = (s: Step): void => {
          came = s.n;
          own = treeOf(dir).get(JOURNAL);
          // The journal comes last, so it is never there without its files.
          for (const [name] of [...foreign].sort(([a], [b]) => Number(a === JOURNAL) - Number(b === JOURNAL))) {
            mkdirSync(join(dir, name, '..'), { recursive: true });
            cpSync(join(waiting, name), join(dir, name));
          }
        };
        const ended = await watched(dir, {
          before: (s) => {
            if (named > 0 && came === 0 && readsBack(s)) arrive(s);
          },
          after: (s) => {
            if (named > 0 || s.op !== 'rename' || s.to !== JOURNAL) return;
            named = s.n;
            if (moment === 'right after the new name') arrive(s);
          },
        }, () => doStep(kind, dir));
        const first = ended.steps.find((s) => s.n > named && readsBack(s))?.n ?? 0;
        assert.ok(named > 0 && came > 0, `${moment}: the files came`);
        assert.ok(first > 0, `${moment}: the run reads its journal back`);
        assert.ok(moment === 'right after the new name' ? came === named && first > came : came === first, `${moment}: named at ${named}, came at ${came}, read back at ${first}`);
        assert.ok(own !== undefined && own !== treeOf(waiting).get(JOURNAL), `${moment}: the run's own journal lay there, and it was another one`);

        assert.ok(ended.error !== undefined, `${moment}: the run does not say that it succeeded`);
        assert.equal(ended.error.reason, 'step-waiting', `${moment}: ${String(ended.error)}`);
        assert.match(ended.error.message, /changed-meanwhile/u, moment);
        const now = treeOf(dir);
        for (const name of [SEAL, ...journal.moves.map((move) => move.to)]) assert.equal(now.get(name), base.get(name), `${moment}: ${plainName(name)} is as it was`);
        for (const [name, mark] of foreign) assert.equal(now.get(name), mark, `${moment}: ${plainName(name)} of the others stays`);

        const checked = await cli(['case', 'check', dir]);
        assert.equal(checked.code, 0, `${moment}: ${checked.text}`);
        await assertWhole(dir, `${moment}, after the check`);
        assert.equal(readFileSync(join(dir, SEAL), 'utf8'), journal.sealText, `${moment}: the step of the others was finished`);
        await assertUsable(dir, `${moment}, afterwards`, kind === 'upgrade');
      }
    });
  }
});

describe('a journal that must not be finished', () => {
  /** The step is not finished and the seal is as it was, whatever else happens. */
  async function assertNeverFinished(dir: string, what: string, outcome?: string): Promise<void> {
    const seal = readFileSync(join(dir, SEAL), 'utf8');
    const caseJson = readFileSync(join(dir, 'case.json'), 'utf8');
    const got = await tool.finishInterrupted(dir);
    assert.notEqual(got, 'finished', what);
    if (outcome !== undefined) assert.equal(got, outcome, what);
    assert.equal(readFileSync(join(dir, SEAL), 'utf8'), seal, `${what}: the seal is unchanged`);
    assert.equal(readFileSync(join(dir, 'case.json'), 'utf8'), caseJson, `${what}: case.json is unchanged`);
  }

  for (const kind of ['reseal', 'upgrade'] as const) {
    it(`${WORDS[kind]}: right hashes without a good signature, or with one of another key`, async () => {
      for (const placed of [0, 1]) {
        for (const wrong of ['spoilt', 'of a stranger'] as const) {
          const { dir, done } = await waitingCase(kind, placed);
          const file = join(dir, `signatures/${done.seq}.json`);
          if (wrong === 'spoilt') writeFileSync(file, readFileSync(file, 'utf8').replace(/"signature":"(.)/u, (_all, c: string) => `"signature":"${c === 'A' ? 'B' : 'A'}`));
          else await signedByStranger(dir, done.journal);
          await assertNeverFinished(dir, `${wrong}, ${placed} replaced`, 'waiting');
          arrives(done, dir, `signatures/${done.seq}.json`);
          await assertFinishes(dir, done.journal.sealText, 'with the right signature');
        }
      }
    });
  }

  it('a reseal of a signed case whose key was taken out of case.json', async () => {
    for (const placed of [0, 1]) {
      const { dir, done } = await waitingCase('reseal', placed);
      const info = JSON.parse(readFileSync(join(dir, 'case.json'), 'utf8')) as { encrypted: Record<string, unknown> };
      delete info.encrypted['signing'];
      writeFileSync(join(dir, 'case.json'), JSON.stringify(info));
      await assertNeverFinished(dir, `${placed} replaced`, 'waiting');
      arrives(done, dir, 'case.json');
      await assertFinishes(dir, done.journal.sealText, 'with the right case.json');
    }
  });

  it('a new key of a stranger for a signed case whose key was taken out of case.json', async () => {
    const dir = copyOf(bases.dirs.reseal);
    const info = JSON.parse(readFileSync(join(dir, 'case.json'), 'utf8')) as { encrypted: Record<string, unknown> };
    delete info.encrypted['signing'];
    writeFileSync(join(dir, 'case.json'), JSON.stringify(info));
    await strangersKey(dir);
    await assertNeverFinished(dir, 'the seal shows that there was a key');
    assert.equal((await tool.checkSeal(dir)).signature?.problem, 'signing-removed');
  });

  it('adding a signing key with a case.json that names none', async () => {
    const dir = copyOf(bases.dirs.upgrade);
    await strangersKey(dir, { nameNoKey: true });
    await assertNeverFinished(dir, 'no key named');
  });

  it('a journal in another form is dropped, and only its own staged files go', async () => {
    for (const [kind, placed] of [['reseal', 0], ['unsigned', 0], ['upgrade', 1]] as const) {
      const { dir, done } = await waitingCase(kind, placed);
      writeFileSync(join(dir, 'signatures-of-others.txt'), 'x');
      editJournal(dir, (j) => {
        const lines = j.sealText.split('\n').filter((l) => l !== '');
        return { ...j, sealText: `${[...lines, forgeLine(lines, {})].join('\n')}\n` };
      });
      const before = treeOf(dir);
      assert.equal(await tool.finishInterrupted(dir), 'dropped');
      const staged = done.journal.moves.slice(placed).map((m) => m.from);
      const now = treeOf(dir);
      assert.deepEqual([...before.keys()].filter((n) => !now.has(n)).sort(), [JOURNAL, ...staged].sort(), `${WORDS[kind]}: neither a key nor a signature goes`);
      for (const [n, mark] of now) assert.equal(mark, before.get(n), n);
    }
  });

  it('a journal that names a file outside, or something that is no plain file, loses only itself', async () => {
    const twoLines = (sealText: string): string => {
      const lines = sealText.split('\n').filter((l) => l !== '');
      return `${[...lines, forgeLine(lines, {})].join('\n')}\n`;
    };
    for (const strange of ['../x', 'link', 'folder'] as const) {
      if (strange === 'link' && NO_LINKS !== false) continue;
      const { dir, done } = await waitingCase('reseal');
      const outside = join(dir, '..', 'x');
      writeFileSync(outside, 'not of this case');
      const first = done.journal.moves[0] as { from: string };
      if (strange !== '../x') rmSync(join(dir, first.from));
      if (strange === 'link') symlinkSync(outside, join(dir, first.from));
      if (strange === 'folder') mkdirSync(join(dir, first.from));
      editJournal(dir, (j) => ({ ...j, sealText: twoLines(j.sealText), ...(strange === '../x' ? { moves: [{ ...j.moves[0], from: '../x' }, j.moves[1]] } : {}) }));
      const before = treeOf(dir);
      assert.equal(await tool.finishInterrupted(dir), 'dropped', strange);
      before.delete(JOURNAL);
      assertSame(dir, before, strange);
      assert.equal(readFileSync(outside, 'utf8'), 'not of this case', strange);
    }
  });
});

describe('a new step on a case with a journal that waits', () => {
  for (const kind of KINDS) {
    it(`${WORDS[kind]}: if it fails before its own journal, the waiting step keeps its signature and all its files`, async () => {
      for (const [what, fits] of OWN) {
        if (what === 'the signature' && kind === 'unsigned') continue;
        const { dir, done } = await waitingCase(kind);
        rmSync(join(dir, (done.journal.moves[0] as { from: string }).from));
        const before = treeOf(dir);
        const ended = await watched(dir, { fault: noRoomFor(fits) }, () => doStep(kind, dir));
        assert.equal(ended.error?.code, 'ENOSPC', `no room for ${what}: ${String(ended.error)}`);
        assertSame(dir, before, `no room for ${what}`);
        arrives(done, dir, (done.journal.moves[0] as { from: string }).from);
        await assertFinishes(dir, done.journal.sealText, 'once the missing file is there');
      }
    });

    it(`${WORDS[kind]}: if it succeeds, nothing of the waiting step is left`, async () => {
      const { dir, done } = await waitingCase(kind);
      rmSync(join(dir, (done.journal.moves[0] as { from: string }).from));
      await doStep(kind, dir);
      await assertWhole(dir, 'after the new step');
      assert.notEqual(readFileSync(join(dir, SEAL), 'utf8'), done.journal.sealText, 'the new step, not the old one');
      assert.deepEqual(tempsIn(dir), [], 'no staged files');
      assert.deepEqual(signaturesIn(dir), signaturesIn(done.done), 'no signature put aside');
      await assertUsable(dir, 'afterwards');
    });
  }

  /**
   * What: A signed case with a capture that no signature covers yet, in
   *   which a reseal waits and cannot be finished.
   * Why: Confirming adds one seal line, as the reseal does, so both want to
   *   give their signature the same name.
   * Security/quality: The state comes from a real reseal stopped with its
   *   journal in place.
   */
  async function unconfirmedWaiting(): Promise<{ dir: string; seq: number; sealText: string; missing: string; arrive: () => void }> {
    const from = copyOf(bases.dirs.reseal);
    await tool.appendToEncryptedCase(from, await capture(6), {});
    const { stops, error } = await stopsOf(from, () => doStep('reseal', from));
    assert.equal(error, undefined);
    const waiting = (stops.find((s) => existsSync(join(s.dir, JOURNAL))) as { dir: string }).dir;
    rmSync(join(waiting, LOCK), { force: true });
    const { sealText, moves } = JSON.parse(readFileSync(join(waiting, JOURNAL), 'utf8')) as { sealText: string; moves: Array<{ from: string }> };
    const missing = (moves[0] as { from: string }).from;
    const dir = copyOf(waiting);
    rmSync(join(dir, missing));
    return { dir, seq: sealText.split('\n').filter((l) => l !== '').length, sealText, missing, arrive: () => cpSync(join(waiting, missing), join(dir, missing)) };
  }

  /** What a signature says about its seal line. */
  const lineSigned = (text: string): { seq: number; sealLineSha256: string } => (JSON.parse(text) as { statement: { seq: number; sealLineSha256: string } }).statement;

  it('confirming captures takes the name of the waiting signature: if it fails, that one is back; once its line is in the seal, the new one stays', async () => {
    for (const inSeal of [false, true]) {
      const { dir, seq, sealText, arrive } = await unconfirmedWaiting();
      const name = `signatures/${seq}.json`;
      const before = treeOf(dir);
      const old = readFileSync(join(dir, name), 'utf8');
      assert.deepEqual([linesIn(dir).length + 1, lineSigned(old).seq], [seq, seq], 'the waiting signature is for the next line');
      // The signature that lies under the name just before the new seal is written.
      let replaced = '';
      let named = false;
      const ended = await watched(dir, {
        before: (s) => void (writesNewSeal(s) && (replaced = readFileSync(join(dir, name), 'utf8'))),
        after: (s) => void (named ||= s.to === SEAL),
        fault: inSeal ? (s) => (named && s.path === SEAL && s.op === 'readFile' ? { at: 'before', code: 'EIO' } : undefined) : noRoomFor(writesNewSeal),
      }, () => tool.signCase(dir, KEYS));
      assert.equal(ended.error?.code, inSeal ? 'EIO' : 'ENOSPC', String(ended.error));
      assert.notEqual(replaced, '', 'the new seal was begun');
      assert.notEqual(replaced, old, 'the signature of the confirmation lay under the name of the waiting one');
      assert.equal(lineSigned(replaced).seq, seq, 'both have the same number');
      assert.notEqual(lineSigned(replaced).sealLineSha256, lineSigned(old).sealLineSha256, 'for different lines');
      if (inSeal) {
        assert.equal(readFileSync(join(dir, name), 'utf8'), replaced, 'the signature is that of the new line');
        assert.equal(lineSigned(replaced).sealLineSha256, sha(linesIn(dir).at(-1) as string), 'and that line is in the seal');
        assert.equal((await tool.checkSeal(dir)).ok, true, 'the case is whole');
      } else {
        assertSame(dir, before, 'as if nothing had been tried');
        arrive();
        await assertFinishes(dir, sealText, 'once the missing file is there');
      }
    }
  });

  it('an event leaves the signature of the waiting step as it is, whether it fails or not', async () => {
    for (const fails of [true, false]) {
      const { dir, done } = await waitingCase('reseal');
      rmSync(join(dir, (done.journal.moves[0] as { from: string }).from));
      const before = treeOf(dir);
      const lines = linesIn(dir).length;
      const ended = await watched(dir, fails ? { fault: noRoomFor(writesNewSeal) } : {}, () => tool.encryptedCaseTransfer(dir, KEYS, 'handed-over', { target: 'Kim' }));
      assert.equal(ended.error?.code, fails ? 'ENOSPC' : undefined, String(ended.error));
      if (fails) assertSame(dir, before, 'as if nothing had been tried');
      else {
        assert.equal(linesIn(dir).length, lines + 2, 'an event adds two lines');
        assert.equal(treeOf(dir).get(`signatures/${done.seq}.json`), before.get(`signatures/${done.seq}.json`), 'the waiting signature');
        assert.equal((await tool.checkSeal(dir)).ok, true, 'the case is whole');
      }
    }
  });

  it('a signature that someone else puts there meanwhile is neither removed nor replaced', async () => {
    const { dir, done } = await waitingCase('reseal');
    rmSync(join(dir, (done.journal.moves[0] as { from: string }).from));
    const file = join(dir, `signatures/${done.seq}.json`);
    let reached = false;
    const ended = await watched(dir, { fault: (s) => {
      if (!/^seal\.pending\.json\..+\.tmp$/u.test(s.path) || s.kind !== 'data') return undefined;
      reached = true;
      writeFileSync(file, 'of someone else');
      return { at: 'empty', code: 'ENOSPC' };
    } }, () => doStep('reseal', dir));
    assert.ok(reached);
    assert.equal(ended.error?.code, 'ENOSPC', String(ended.error));
    assert.equal(readFileSync(file, 'utf8'), 'of someone else');
  });

  /** Finishing gets no room for the new seal until the run writes the first staged file of its own. */
  const finishingFails = (and: (step: Step) => boolean = () => false): Plan => {
    let own = false;
    return { fault: (s) => {
      if (s.kind === 'data' && /^casekey\/signing\.age\..+\.tmp$/u.test(s.path)) own = true;
      return noRoomFor((x) => (!own && writesNewSeal(x)) || and(x))(s);
    } };
  };

  it('adding a signing key again after one or two files were replaced: if it fails before its journal, the next check makes the case whole', async () => {
    for (const placed of [1, 2]) {
      for (const [what, fits] of OWN) {
        const { dir, done } = await waitingCase('upgrade', placed);
        const signature = readFileSync(join(dir, `signatures/${done.seq}.json`), 'utf8');
        let reached = false;
        const ended = await watched(dir, finishingFails((s) => fits(s) && (reached = true)), () => doSameStep('upgrade', dir));
        const words = `${placed} replaced, no room for ${what}`;
        assert.ok(reached, `${words}: the run got to its own step`);
        assert.equal(ended.error?.code, 'ENOSPC', `${words}: ${String(ended.error)}`);
        assert.deepEqual(signaturesIn(dir), [`${done.seq}.json`], words);
        assert.equal(readFileSync(join(dir, `signatures/${done.seq}.json`), 'utf8'), signature, `${words}: the signature of the waiting step is back`);
        assert.equal((await cli(['case', 'check', dir])).code, 0, words);
        await assertWhole(dir, words);
        assert.equal(readFileSync(join(dir, SEAL), 'utf8'), done.journal.sealText, `${words}: the waiting step was finished`);
      }
    }
  });

  it('adding a signing key again after one or two files were replaced: a crash at any step can be put right', async () => {
    for (const placed of [1, 2]) {
      const { dir } = await waitingCase('upgrade', placed);
      const { stops, error } = await stopsOf(dir, () => doStep('upgrade', dir), finishingFails());
      assert.equal(error, undefined, `${placed} replaced: the second try succeeds: ${String(error)}`);
      assert.deepEqual(tempsIn(dir), [], 'nothing is left');
      assert.ok(stops.length > 10, 'the run got to its own step');
      for (const stop of stops) {
        const what = `${placed} replaced, ${stop.where}`;
        await tool.finishInterrupted(stop.dir);
        const seal = await tool.checkSeal(stop.dir);
        if (!seal.ok || seal.pending === true) await doSameStep('upgrade', stop.dir).catch((e: unknown) => assert.fail(`${what}: ${String(e)}`));
        await assertWhole(stop.dir, what);
      }
      await assertUsable((stops[stops.length - 1] as { dir: string }).dir, 'afterwards', true);
    }
  });

  it('replacing a journal never removes a file outside the case or a link', async () => {
    for (const strange of ['../x', 'link'] as const) {
      if (strange === 'link' && NO_LINKS !== false) continue;
      const { dir, done } = await waitingCase('reseal');
      const outside = join(dir, '..', 'x');
      writeFileSync(outside, 'not of this case');
      const first = done.journal.moves[0] as { from: string };
      rmSync(join(dir, first.from));
      if (strange === 'link') symlinkSync(outside, join(dir, first.from));
      else editJournal(dir, (j) => ({ ...j, moves: [{ ...j.moves[0], from: '../x' }, j.moves[1]] }));
      // The journal cannot be read at first, so it is still there when the
      // run comes to its own step.
      let own = false;
      let failed = 0;
      const ended = await watched(dir, { fault: (s) => {
        if (s.kind === 'data' && s.path !== LOCK) own = true;
        if (own || s.path !== JOURNAL || s.kind !== 'read') return undefined;
        failed += 1;
        return { at: 'before', code: 'EIO' };
      } }, () => doStep('reseal', dir));
      assert.ok(failed > 0, `${strange}: reading the journal was tried`);
      assert.equal(ended.error, undefined, `${strange}: ${String(ended.error)}`);
      assert.equal(readFileSync(outside, 'utf8'), 'not of this case', strange);
      if (strange === 'link') assert.ok(lstatSync(join(dir, first.from)).isSymbolicLink(), 'the link stays');
      assert.ok(!existsSync(join(dir, JOURNAL)), strange);
      assert.equal((await tool.checkSeal(dir)).ok, true, strange);
    }
  });
});

describe('the run that began the step', () => {
  for (const kind of KINDS) {
    it(`${WORDS[kind]}: if the files can never be replaced, it says that the step waits, and why`, async () => {
      const dir = copyOf(bases.dirs[kind]);
      const { seq, journal } = await doneOf(kind);
      const targets = journal.moves.map((m) => m.to);
      const ended = await watched(dir, { fault: (s) => (s.op === 'rename' && targets.includes(s.to ?? '') ? { at: 'before', code: 'EACCES' } : undefined) }, () => doStep(kind, dir));
      assert.equal(ended.error?.reason, 'step-waiting', String(ended.error));
      assert.match(ended.error?.message ?? '', /EACCES/u);
      assert.ok(existsSync(join(dir, JOURNAL)));
      if (kind !== 'unsigned') assert.ok(existsSync(join(dir, `signatures/${seq}.json`)), 'its signature stays');
      assert.equal(await tool.finishInterrupted(dir), 'finished');
      await assertWhole(dir, 'the next run');
    });

    it(`${WORDS[kind]}: if nobody can tell whether the journal got its name, the step counts as begun`, async () => {
      const dir = copyOf(bases.dirs[kind]);
      const { seq } = await doneOf(kind);
      let named = false;
      const ended = await watched(dir, { fault: (s) => {
        if (s.to === JOURNAL) {
          named = true;
          return { at: 'after', code: 'EIO' };
        }
        return named && s.path === JOURNAL ? { at: 'before', code: 'EIO' } : undefined;
      } }, () => doStep(kind, dir));
      assert.equal(ended.error?.reason, 'step-waiting', String(ended.error));
      assert.match(ended.error?.message ?? '', /EIO/u);
      if (kind !== 'unsigned') assert.ok(existsSync(join(dir, `signatures/${seq}.json`)), 'its signature stays');
      await tool.finishInterrupted(dir);
      await assertWhole(dir, 'the next run');
    });

    it(`${WORDS[kind]}: everything is on the disk before what relies on it`, async () => {
      const { steps, journal } = await doneOf(kind);
      const at = (what: string, fits: (s: Step) => boolean): number => {
        const found = steps.find(fits);
        assert.ok(found !== undefined, `there is a step: ${what}`);
        return found.n;
      };
      const journalNamed = at('the journal gets its name', (s) => s.op === 'rename' && s.to === JOURNAL);
      const firstReplaced = at('the first file is replaced', (s) => s.op === 'rename' && journal.moves.some((m) => m.to === s.to));
      const lastReplaced = Math.max(...steps.filter((s) => s.op === 'rename' && journal.moves.some((m) => m.to === s.to)).map((s) => s.n));
      const sealNamed = at('the seal gets its name', (s) => s.op === 'rename' && s.to === SEAL);
      const journalGone = at('the journal goes', (s) => (s.op === 'rm' || s.op === 'unlink') && s.path === JOURNAL);
      /** A path is forced to the disk after "from" and before "to"; folders cannot be on Windows. */
      const forced = (what: string, fits: (path: string) => boolean, from: number, to: number): void => assert.ok(steps.some((s) => s.op === 'sync' && fits(s.path) && s.n > from && s.n < to), `${what} is forced to the disk in time`);
      const folderForced = (folder: string, what: string, from: number, to: number): void => {
        if (process.platform !== 'win32') forced(`the folder "${folder}" with ${what}`, (p) => p === folder, from, to);
      };
      /** All that was written under a name that fits is forced to the disk after the last of it, under that name or the one it got. */
      const written = (what: string, fits: (path: string) => boolean, to: number): void => {
        const names = new Set(steps.filter((s) => s.kind === 'data' && fits(s.path)).map((s) => s.path));
        assert.ok(names.size > 0, `${what} is written`);
        for (const name of names) {
          const later = steps.find((s) => s.op === 'rename' && s.path === name)?.to;
          forced(`${what} (${plainName(name)})`, (p) => p === name || p === later, Math.max(...steps.filter((s) => s.kind === 'data' && s.path === name).map((s) => s.n)), to);
        }
      };
      for (const m of journal.moves) written(`the staged ${plainName(m.to)}`, (p) => p.startsWith(`${m.to}.`), journalNamed);
      const folderOf = (name: string): string => (name.includes('/') ? (name.split('/')[0] as string) : '');
      const folders = [...new Set(journal.moves.map((m) => folderOf(m.to)))];
      for (const f of folders) {
        const staged = steps.filter((s) => s.kind === 'data' && journal.moves.some((m) => folderOf(m.to) === f && s.path.startsWith(`${m.to}.`)));
        folderForced(f, 'the staged files', Math.max(...staged.map((s) => s.n)), journalNamed);
      }
      if (kind !== 'unsigned') {
        written('the signature', (p) => p.startsWith('signatures/'), journalNamed);
        folderForced('signatures', 'the signature', at('the signature gets its name', (s) => s.op === 'rename' && /^signatures\/\d+\.json$/u.test(s.to ?? '')), journalNamed);
      }
      written('the journal', (p) => p.startsWith(`${JOURNAL}.`), journalNamed);
      folderForced('', 'the journal', journalNamed, firstReplaced);
      written('the new seal', (p) => p.startsWith(`${SEAL}.`), firstReplaced);
      for (const f of new Set([...folders, ''])) folderForced(f, 'the replaced files', lastReplaced, sealNamed);
      folderForced('', 'the new seal', sealNamed, journalGone);
    });
  }
});

describe('steps without a journal', () => {
  /** Adds a line of a key holder that replaces no file. */
  const STEPS: ReadonlyArray<readonly [what: string, make: () => Promise<string>, step: (dir: string) => Promise<unknown>]> = [
    ['confirming captures', async () => {
      const dir = copyOf(bases.dirs.reseal);
      await tool.appendToEncryptedCase(dir, await capture(7), {});
      return dir;
    }, (dir) => tool.signCase(dir, KEYS)],
    ['an event of the case', async () => copyOf(bases.dirs.reseal), (dir) => tool.encryptedCaseTransfer(dir, KEYS, 'handed-over', { target: 'Kim' })],
  ];
  for (const [what, make, step] of STEPS) {
    it(`${what}: if the seal cannot be read back, the signature of its line stays`, async () => {
      const base = await make();
      for (const lasting of [false, true]) {
        const dir = copyOf(base);
        const before = signaturesIn(dir).length;
        let named = false;
        let failed = false;
        const ended = await watched(dir, { after: (s) => void (named ||= s.to === SEAL), fault: (s) => {
          if (!named || s.path !== SEAL || s.kind !== 'read' || (failed && !lasting)) return undefined;
          failed = true;
          return { at: 'before', code: 'EIO' };
        } }, () => step(dir));
        assert.ok(failed, 'reading back was tried');
        assert.ok(ended.error !== undefined, 'the run says that it failed');
        assert.equal(signaturesIn(dir).length, before + 1, lasting ? 'the seal can never be read' : 'the line is in the seal');
        await assertWhole(dir, 'afterwards');
      }
    });

    it(`${what}: if the new seal cannot be written, the signature goes again, and nothing else is left`, async () => {
      const dir = await make();
      const before = treeOf(dir);
      const ended = await watched(dir, { fault: noRoomFor(writesNewSeal) }, () => step(dir));
      assert.equal(ended.error?.code, 'ENOSPC', String(ended.error));
      assertSame(dir, before, 'as if nothing had been tried');
      await assertWhole(dir, 'afterwards');
    });
  }
});

describe('something else under the name of the journal', () => {
  /**
   * What: Waits for work on a case with a pipe in it for some seconds.
   * Why: Reading a pipe nobody writes to never ends.
   * Security/quality: Opening the pipe for writing lets such a read end, so
   *   a fault fails the test and does not hold the whole run.
   */
  async function inTime<T>(dir: string, work: Promise<T>): Promise<T> {
    let timer: NodeJS.Timeout | undefined;
    const late = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        try {
          closeSync(openSync(join(dir, JOURNAL), constants.O_WRONLY | constants.O_NONBLOCK));
        } catch { /* nobody reads it */ }
        reject(new Error('it hangs'));
      }, 3_000);
    });
    try {
      return await Promise.race([work, late]);
    } finally {
      clearTimeout(timer);
    }
  }

  const THINGS: ReadonlyArray<readonly [what: string, make: (path: string) => void, skip: string | false]> = [
    ['a folder', (p) => mkdirSync(p), false],
    ['a pipe', (p) => void execFileSync('mkfifo', [p]), NO_PIPES],
    ['a link', (p) => {
      writeFileSync(`${p}-target`, '{}');
      symlinkSync(`${p}-target`, p);
    }, NO_LINKS],
    ['a link to nothing', (p) => symlinkSync(`${p}-nowhere`, p), NO_LINKS],
  ];
  for (const [what, make, skip] of THINGS) {
    it(`${what}: nothing hangs, captures go on, and the user is told to move it`, { skip }, async () => {
      const dir = copyOf(bases.dirs.reseal);
      make(join(dir, JOURNAL));
      const kind = lstatSync(join(dir, JOURNAL)).mode;
      assert.equal(await inTime(dir, tool.finishInterrupted(dir)), 'waiting');
      await assertWholeButWaiting(dir, what);
      await inTime(dir, tool.appendToEncryptedCase(dir, await capture(8), {}));
      assert.equal(lstatSync(join(dir, JOURNAL)).mode, kind, 'it stays');
      for (const [lang, advice] of [['de', /seal\.pending\.json[^]*verschieb/iu], ['en', /seal\.pending\.json[^]*\bmove\b/iu]] as const) {
        const r = await inTime(dir, cli(['case', 'check', dir], lang));
        assert.equal(r.code, 0, r.text);
        assert.match(r.text, advice);
      }
    });
  }
});

describe('a destruction that was cut short', () => {
  it('is finished although a journal of another step lies there: no key stays', async () => {
    const dir = copyOf(bases.dirs.reseal);
    const destroy = (at: string): Promise<unknown> => tool.destroyCase(at, KEYS, { confirm: bases.caseId });
    const { stops, error } = await stopsOf(dir, () => destroy(dir));
    assert.equal(error, undefined);
    const begun = stops.filter((s) => (JSON.parse(linesIn(s.dir).at(-1) as string) as { action: string }).action === 'destroyed' && existsSync(join(s.dir, 'keys')));
    assert.ok(begun.length > 0, 'it stopped after its seal line and before the last key');
    const { waiting, journal } = await doneOf('reseal');
    for (const stop of [begun[0], begun[begun.length - 1]] as Array<{ dir: string }>) {
      for (const name of [JOURNAL, ...journal.moves.map((m) => m.from)]) cpSync(join(waiting, name), join(stop.dir, name));
      await destroy(stop.dir);
      for (const folder of ['keys', 'casekey', 'shares']) assert.ok(!existsSync(join(stop.dir, folder)), `${folder} is gone`);
      const seal = await tool.checkSeal(stop.dir);
      assert.ok(seal.destroyed !== undefined && seal.destroyed.unfinished === undefined, seal.problem);
    }
  });
});

describe('the lock file', () => {
  it('is gone again if it could be made but not written', async () => {
    const { NODE_LOCK_FS } = await import('../src/filelock.ts');
    const dir = place('lock');
    mkdirSync(dir);
    for (const at of ['empty', 'half'] as const) {
      const ended = await watched(dir, { fault: (s) => (s.kind === 'data' ? { at, code: 'ENOSPC' } : undefined) }, () => NODE_LOCK_FS.create(join(dir, LOCK), 'text of the lock\n', 0o644));
      assert.equal(ended.error?.code, 'ENOSPC');
      assert.ok(!existsSync(join(dir, LOCK)), at);
    }
    // One that is there already belongs to another run and stays.
    writeFileSync(join(dir, LOCK), 'of another run');
    await assert.rejects(NODE_LOCK_FS.create(join(dir, LOCK), 'text of the lock\n', 0o644), { code: 'EEXIST' });
    assert.equal(readFileSync(join(dir, LOCK), 'utf8'), 'of another run');
  });
});
