/**
 * What: The tests that let every single file step of a key holder's step go
 *   wrong, and then every single file step of finishing it.
 * Why: The promise is the same for all of them: whatever fails or stops, the
 *   next command without a fault makes the case whole. Shared by the
 *   test files, so that breaking off and finishing run side by side.
 * Security/quality: The steps are taken from a real run without a fault, so
 *   none is forgotten when the tool changes. Each run works on a copy.
 */
import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { it } from 'node:test';
import { assertUsable, assertWhole, bases, cli, doneOf, doSameStep, JOURNAL, type Kind, LOCK, newSealsIn, onCopy, SEAL, signaturesIn, tempsIn, tool, waitingCase, WORDS } from './journalcase.ts';
import { failAt, type Fault, fullFrom, needsRoom, plainName, type Step, told, treeOf, watched } from './journalfs.ts';

/**
 * What: Collects what went wrong in many runs and fails once with all of it.
 * Why: One failing step must not hide the others.
 * Security/quality: The number of runs is checked, too, so a test that did
 *   nothing never passes.
 */
class Findings {
  private readonly found: string[] = [];
  private runs = 0;
  /** Runs one look on a copy of a folder; an error is noted under the given words. */
  async look(what: string, from: string, check: (dir: string) => Promise<void>): Promise<void> {
    this.runs += 1;
    await onCopy(from, check).catch((error: unknown) => void this.found.push(`${what}: ${(error as Error).message.split('\n')[0]}`));
  }
  /** Fails if anything was found. */
  end(): void {
    assert.ok(this.runs > 0, 'nothing was tried');
    assert.equal(this.found.length, 0, `${this.found.length} of ${this.runs} runs:\n${this.found.slice(0, 25).join('\n')}`);
  }
}

/** The same look of a case, but for random names and contents. */
const looksLike = (dir: string): string => [...treeOf(dir)].map(([n, mark]) => (n === SEAL ? `${n} ${Buffer.from(mark, 'base64').toString().split('\n').length}` : plainName(n))).sort().join('\n');

/**
 * What: What a user can do with a case after it was made whole, tried once
 *   for every different outcome.
 * Why: Opening and capturing take longer than all the rest.
 * Security/quality: Outcomes differ by the files that are there and the
 *   number of seal lines. Done last, as it changes the case; and on the same
 *   folder, as this process remembers a lock it could not remove by its place.
 */
function usableOnce(kind: Kind): (dir: string, what: string) => Promise<void> {
  const seen = new Set<string>();
  return async (dir, what) => {
    const look = looksLike(dir);
    if (seen.has(look)) return;
    seen.add(look);
    await assertUsable(dir, what, kind === 'upgrade');
  };
}

/** The faults a step can have by itself. */
function faultsOf(step: Step): Fault[] {
  if (step.kind === 'read') return [{ at: 'before', code: 'EIO' }];
  const all: Fault[] = [{ at: 'before', code: 'EIO' }, { at: 'after', code: 'EIO' }];
  return step.kind === 'data' ? [...all, { at: 'half', code: 'EIO' }] : all;
}

/** Whether a fault says that the lock could not be made although it was: no system does that, and nobody could tell whose it is. */
const strangeLock = (step: Step, fault: Fault): boolean => step.path === LOCK && step.op === 'open' && fault.at === 'after';

/** Whether the fault hits the removal of a new seal itself, so that nobody could remove it. */
const keepsNewSeal = (step: Step): boolean => (step.op === 'rm' || step.op === 'unlink') && step.path.startsWith(`${SEAL}.`);

/** Defines the tests for the step itself. */
export function stepTests(kind: Kind): void {
  const words = WORDS[kind];

  it(`${words}: one fault at any file step never harms the case, and the first cause is named`, async () => {
    const { steps } = await doneOf(kind);
    const usable = usableOnce(kind);
    const findings = new Findings();
    // What is read before anything was written can harm nothing.
    const firstChange = steps.find((s) => s.kind !== 'read' && s.path !== LOCK)?.n ?? 0;
    for (const planned of steps.filter((s) => s.kind !== 'read' || s.n > firstChange)) {
      for (const fault of faultsOf(planned)) {
        if (strangeLock(planned, fault)) continue;
        const what = `${fault.at} ${told(planned)}`;
        await findings.look(what, bases.dirs[kind], async (dir) => {
          const signatures = signaturesIn(dir);
          let journalThere = false;
          const plan = failAt(planned.n, fault);
          const ended = await watched(dir, { ...plan, fault: (s) => {
            if (s.n === planned.n) journalThere = existsSync(join(dir, JOURNAL)) || (s.to === JOURNAL && fault.at === 'after');
            return plan.fault?.(s);
          } }, () => doSameStep(kind, dir));
          assert.ok(ended.steps.length >= planned.n, 'the fault was reached');
          if (!keepsNewSeal(planned)) assert.deepEqual(newSealsIn(dir).map(plainName), [], 'no new seal is left under its temporary name');
          if (journalThere) assert.equal(ended.error, undefined, 'with the journal in place, the same run finishes at the second try');
          if (ended.error !== undefined) {
            assert.ok(!existsSync(join(dir, JOURNAL)), 'no journal is left');
            if (planned.kind !== 'read') assert.equal(ended.error.code, 'EIO', `the first cause, not ${String(ended.error)}`);
            if (planned.op !== 'rm' && planned.op !== 'unlink' && !(planned.op === 'open' && fault.at === 'after')) {
              assert.deepEqual(tempsIn(dir).map(plainName), [], 'its staged files are gone');
              assert.deepEqual(signaturesIn(dir), signatures, 'its signature is gone');
            }
          }
          await tool.finishInterrupted(dir);
          await assertWhole(dir, 'next run');
          await usable(dir, 'next run');
        });
      }
    }
    findings.end();
  });

  it(`${words}: a crash at any file step leaves a case the next run makes whole`, async () => {
    const { stops, journal } = await doneOf(kind);
    const usable = usableOnce(kind);
    const findings = new Findings();
    for (const stop of stops) {
      await findings.look(stop.where, stop.dir, async (dir) => {
        const begun = existsSync(join(dir, JOURNAL));
        await tool.finishInterrupted(dir);
        await assertWhole(dir, 'next run');
        if (begun) assert.equal(readFileSync(join(dir, SEAL), 'utf8'), journal.sealText, 'the step was finished, not lost');
        await usable(dir, 'next run');
      });
    }
    findings.end();
  });

  it(`${words}: a disk that is full from any step on loses nothing, and checking it leaves neither files nor a lock`, async () => {
    const { steps } = await doneOf(kind);
    const usable = usableOnce(kind);
    const findings = new Findings();
    for (const planned of steps.filter(needsRoom)) {
      await findings.look(`from ${told(planned)}`, bases.dirs[kind], async (dir) => {
        const ended = await watched(dir, fullFrom(planned.n), () => doSameStep(kind, dir));
        const begun = existsSync(join(dir, JOURNAL));
        assert.ok(ended.error !== undefined, 'the run says that it failed');
        if (begun) assert.equal(ended.error.reason, 'step-waiting');
        assert.match(begun ? ended.error.message : String(ended.error.code), /ENOSPC/u, 'the first cause');
        assert.ok(!existsSync(join(dir, LOCK)), 'the run leaves no lock');
        const temps = tempsIn(dir);
        assert.deepEqual(newSealsIn(dir).map(plainName), [], 'the run leaves no new seal');
        if (!begun) assert.deepEqual(temps.map(plainName), [], 'the run leaves no staged files');
        for (const time of [1, 2, 3]) {
          const checked = await watched(dir, fullFrom(1), () => cli(['case', 'check', dir]));
          assert.equal(checked.error, undefined);
          assert.ok(tempsIn(dir).length <= temps.length, `check ${time} on the full disk leaves files: ${tempsIn(dir).map(plainName).join(', ')}`);
          assert.deepEqual(newSealsIn(dir).map(plainName), [], `check ${time} on the full disk leaves a new seal`);
          assert.ok(!existsSync(join(dir, LOCK)), `check ${time} on the full disk leaves a lock`);
        }
        assert.equal((await cli(['case', 'check', dir])).code, 0, 'the check once there is room');
        await assertWhole(dir, 'once there is room');
        await usable(dir, 'once there is room');
      });
    }
    findings.end();
  });
}

/**
 * What: Defines the tests in which finishing a waiting step fails, too.
 * Why: What keeps the first run from ending often keeps the next one from it
 *   as well; the step must then still be there for the one after that.
 * Security/quality: Every reading and every changing step of finishing is
 *   made to fail once, and in a second run from there on for good.
 */
export function finishingTests(kind: Kind): void {
  it(`${WORDS[kind]}: a second fault at any step of finishing, once or for good, loses nothing`, async () => {
    const { journal } = await doneOf(kind);
    const usable = usableOnce(kind);
    const findings = new Findings();
    // The states a first run leaves: none to all of the files replaced, and
    // the new seal in place with the journal still there.
    const states: Array<{ what: string; dir: string }> = [];
    for (let placed = 0; placed <= journal.moves.length; placed += 1) states.push({ what: `${placed} replaced`, dir: (await waitingCase(kind, placed)).dir });
    const sealed = (await waitingCase(kind, journal.moves.length)).dir;
    writeFileSync(join(sealed, SEAL), journal.sealText);
    states.push({ what: 'new seal', dir: sealed });
    for (const state of states) {
      let clean: readonly Step[] = [];
      await findings.look(`${state.what}, no second fault`, state.dir, async (dir) => {
        const ended = await watched(dir, {}, () => tool.finishInterrupted(dir));
        clean = ended.steps;
        assert.equal(ended.value, 'finished');
        await assertWhole(dir, 'at once');
      });
      assert.ok(clean.length > 0, `${state.what}: finishing takes steps`);
      for (const planned of clean) {
        for (const on of [false, true]) {
          for (const fault of on ? faultsOf(planned).slice(0, 1) : faultsOf(planned)) {
            if (strangeLock(planned, fault)) continue;
            await findings.look(`${state.what}, ${on ? 'from' : 'at'} ${told(planned)}, ${fault.at}`, state.dir, async (dir) => {
              const ended = await watched(dir, failAt(planned.n, fault, on), () => tool.finishInterrupted(dir));
              assert.equal(ended.error, undefined, 'finishing never throws');
              if (!on && !keepsNewSeal(planned)) assert.deepEqual(newSealsIn(dir).map(plainName), [], 'no new seal is left under its temporary name');
              if (ended.value !== 'finished') assert.ok(existsSync(join(dir, JOURNAL)), `the journal stays (${String(ended.value)})`);
              await tool.finishInterrupted(dir);
              await assertWhole(dir, 'next run');
              assert.equal(readFileSync(join(dir, SEAL), 'utf8'), journal.sealText, 'the step was finished, not lost');
              await usable(dir, 'next run');
            });
          }
        }
      }
    }
    findings.end();
  });
}
