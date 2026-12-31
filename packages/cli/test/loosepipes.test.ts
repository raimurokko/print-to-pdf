/**
 * What: Tests captures that lie in no case, with a named pipe in the place of
 *   one of their files: checking them, listing their chain of custody and
 *   taking them into a case come to an end. A link in such a capture is still
 *   allowed.
 * Why: A pipe that nobody writes to makes a reader wait for ever. Whether the
 *   user keeps the files of a loose capture elsewhere is their own business;
 *   only what is in a case has to lie there itself.
 * Security/quality: Every command runs in a second process with a limit, and
 *   works on the same capture without the pipe first. A refused capture must
 *   leave the case as it was. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { LANGS, said } from './support/checksaid.ts';
import { captureWithRecord, exchange, NO_PIPES, SecondProcess, stateOf } from './support/notreal.ts';
import { newPath, NO_LINKS, removeAll, TestCase } from './support/signing.ts';

/** Longest time for one test. */
const LIMIT = { timeout: 600_000 } as const;

let whole: TestCase;
let second: SecondProcess | undefined;
before(async () => {
  whole = await TestCase.make('ocfl', { signed: false });
  if (NO_PIPES === false) second = await new SecondProcess(whole.dir).ready();
}, LIMIT);
after(async () => {
  await second?.end();
  removeAll();
});

/** The files of a capture, in its folder or next to it. */
const FILES = {
  'the PDF': (capture: string) => join(capture, 'Page1_pdfa2u.pdf'),
  'the manifest': (capture: string) => join(capture, 'manifest.json'),
  'the chain of custody': (capture: string) => `${capture}_custody.jsonl`,
  'the private record': (capture: string) => `${capture}_private.json`,
} as const;
type Part = keyof typeof FILES;

const validate = (path: string): readonly string[] => ['validate', path, '--pdfa-check', 'off'];

describe('a loose capture with a named pipe in it', { skip: NO_PIPES }, () => {
  /** Runs a command in the second process, which must come to an end (test helper). */
  const ends = (args: readonly string[], lang: 'de' | 'en') => (second as SecondProcess).said(args, { lang });

  for (const part of ['the PDF', 'the manifest', 'the chain of custody', 'the private record'] as const) {
    it(`does not hold the check: ${part}`, LIMIT, async () => {
      const capture = await captureWithRecord(newPath('loose'), 1);
      assert.equal((await said(validate(capture))).code, 0, 'the whole capture passes');
      exchange(FILES[part](capture), 'pipe');
      for (const lang of LANGS) {
        // The capture itself, and the folder it lies in.
        for (const path of [capture, dirname(capture)]) {
          const r = await ends(validate(path), lang);
          // Both files next to it may be missing; then there is only less to check.
          if (part === 'the PDF' || part === 'the manifest') assert.equal(r.code, 1, r.text);
        }
      }
    });
  }

  it('does not hold the list of its chain of custody', LIMIT, async () => {
    const capture = await captureWithRecord(newPath('loose'), 1);
    const args = ['custody', capture, '--list'];
    assert.equal((await said(args)).code, 0, 'the whole chain is listed');
    exchange(FILES['the chain of custody'](capture), 'pipe');
    for (const lang of LANGS) assert.equal((await ends(args, lang)).code, 2);
  });

  for (const part of Object.keys(FILES) as Part[]) {
    it(`is not taken into a case, and the case stays as it is: ${part}`, LIMIT, async () => {
      const capture = await captureWithRecord(newPath('loose'), 1);
      const args = (c: TestCase): readonly string[] => ['case', 'add', c.dir, capture, '--private-record'];
      const taken = await said(args(await whole.copy()));
      assert.equal(taken.code, 0, `the whole capture is taken: ${taken.text}`);
      exchange(FILES[part](capture), 'pipe');
      const c = await whole.copy();
      const was = await stateOf(c.dir);
      for (const lang of LANGS) {
        const r = await ends(args(c), lang);
        assert.equal(r.code, 2, r.text);
        assert.deepEqual(await stateOf(c.dir), was, 'nothing in the case changes');
      }
      const check = await said(['case', 'check', c.dir]);
      assert.equal(check.code, 0, check.text);
    });
  }
});

describe('a loose capture with links in it', { skip: NO_LINKS }, () => {
  it('passes its check, and its chain of custody is listed', LIMIT, async () => {
    const capture = await captureWithRecord(newPath('loose'), 1);
    for (const file of Object.values(FILES)) exchange(file(capture), 'link');
    const checked = await said(validate(capture));
    assert.equal(checked.code, 0, checked.text);
    const listed = await said(['custody', capture, '--list']);
    assert.equal(listed.code, 0, listed.text);
    assert.ok(listed.text.includes(basename(capture)), listed.text);
  });
});
