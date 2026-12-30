/**
 * What: Tests "case verify-proof" with a capture whose manifest or folder is
 *   a link or a pipe: a capture of the user's own outside a case, and one in
 *   a case.
 * Why: A loose copy may be put together as the user likes, also of links; its
 *   manifest counts by its content. In a case a link means that the evidence
 *   lies elsewhere, and a proof must not call that part of the case. So such
 *   a loose copy is not taken into a case either.
 * Security/quality: A pipe could hold the command for ever, so it is run in a
 *   second process that can be ended. The capture is also given as a relative
 *   path, as then its case is not in the words of the command. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { cpSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join, relative } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { LANGS, said } from './support/checksaid.ts';
import { captureWithRecord, exchange, NO_PIPES, sampleCase, type Sample, saysNotReal, SecondProcess, stateOf } from './support/notreal.ts';
import { cases, LAYOUTS, newPath, NO_LINKS, ocflCase, removeAll, TestCase } from './support/signing.ts';

/** Longest time for one test. */
const LIMIT = { timeout: 300_000 } as const;

let sample: Sample;
let folder = '';
let proof = '';
before(async () => {
  sample = await sampleCase('folder', true);
  folder = sample.folders[1];
  const made = await said(['case', 'prove', sample.c.dir, folder]);
  assert.equal(made.code, 0, made.text);
  proof = newPath('proof.json');
  writeFileSync(proof, made.out);
}, LIMIT);
after(removeAll);

/** A copy of the capture outside any case (test helper). */
function loose(): string {
  const dir = join(newPath('loose'), folder);
  cpSync(join(sample.c.dir, folder), dir, { recursive: true });
  return dir;
}

describe('a capture outside a case', () => {
  it('fits the proof, also if its manifest or its folder is a link', { ...LIMIT, skip: NO_LINKS }, async () => {
    for (const entry of ['', 'manifest.json', '.'] as const) {
      const dir = loose();
      if (entry !== '') exchange(entry === '.' ? dir : join(dir, entry), 'link');
      for (const lang of LANGS) {
        const r = await said(['case', 'verify-proof', proof, dir], { lang });
        assert.equal(r.code, 0, `${entry}: ${r.text}`);
        assert.match(r.text, lang === 'de' ? /der Beleg-Ordner passt/u : /the capture folder (?:matches|fits)/u);
      }
    }
  });

  it('is not taken into a case if its manifest is a link, and nothing is written', { ...LIMIT, skip: NO_LINKS }, async () => {
    const capture = await captureWithRecord(newPath('captures'), 3);
    exchange(join(capture, 'manifest.json'), 'link');
    const refused = (e: unknown): boolean => e instanceof cases.CaseError && e.reason === 'bad-capture';
    await assert.rejects(cases.memberOf(capture), refused, 'its identifier is not read through the link');
    for (const layout of LAYOUTS) {
      const c = await TestCase.make(layout);
      const was = await stateOf(c.dir);
      await assert.rejects(layout === 'ocfl' ? ocflCase.importCapture(c.dir, capture, { copied: true }) : cases.addToCase(c.dir, capture), refused, layout);
      if (layout === 'ocfl') for (const lang of LANGS) {
        const r = await said(['case', 'add', c.dir, capture], { lang });
        assert.equal(r.code, 2, r.text);
        assert.ok(r.text.includes(capture), r.text);
      }
      assert.deepEqual(await stateOf(c.dir), was, layout);
    }
  });

  it('does not fit behind a link either, if its manifest is another one', { ...LIMIT, skip: NO_LINKS }, async () => {
    const dir = loose();
    const file = join(dir, 'manifest.json');
    writeFileSync(file, '{"captureId":"another"}');
    exchange(file, 'link');
    assert.equal((await said(['case', 'verify-proof', proof, dir])).code, 1);
  });

  it('does not fit if its manifest is a pipe, and nothing waits for it', { ...LIMIT, skip: NO_PIPES }, async () => {
    const dir = loose();
    const second = await new SecondProcess(sample.c.dir).ready();
    try {
      exchange(join(dir, 'manifest.json'), 'pipe');
      assert.equal((await second.said(['case', 'verify-proof', proof, dir])).code, 1);
    } finally {
      await second.end();
    }
  });
});

describe('a capture in a case', () => {
  /** Runs the command with the path as it is and as a relative one, from the folder of the case (test helper). */
  async function bothWays(c: TestCase, judge: (args: readonly string[], how: string) => Promise<void>): Promise<void> {
    const dir = c.path(folder);
    await judge(['case', 'verify-proof', proof, dir], 'the whole path');
    const back = process.cwd();
    process.chdir(c.dir);
    try {
      assert.equal(relative('.', folder), basename(dir));
      await judge(['case', 'verify-proof', proof, folder], 'the name alone');
      await judge(['case', 'verify-proof', proof, join('.', folder, '..', folder)], 'a way round');
    } finally {
      process.chdir(back);
    }
  }

  it('fits the proof', LIMIT, async () => {
    await bothWays(await sample.c.copy(), async (args, how) => {
      const r = await said(args);
      assert.equal(r.code, 0, `${how}: ${r.text}`);
    });
  });

  for (const [what, entry] of [['the folder of the capture', (): string => folder], ['its manifest', (): string => `${folder}/manifest.json`], ['the log of the case', (): string => 'case-log.jsonl']] as const) {
    it(`is refused with the path if something of the case is a link: ${what}`, { ...LIMIT, skip: NO_LINKS }, async () => {
      const c = await sample.c.copy();
      const path = c.path(entry());
      exchange(path, 'link');
      await bothWays(c, async (args, how) => {
        for (const lang of LANGS) {
          const r = await said(args, { lang });
          assert.equal(r.code, 2, `${how}: ${r.text}`);
          // The folder may be shown as the system names it (macOS: /private/var).
          assert.ok(r.text.includes(path), `${how}: ${r.text}`);
          saysNotReal(r.text.replaceAll(`/private${path}`, path), lang, [path]);
        }
      });
    });
  }

  /**
   * What: Gives the proof and "this folder" to the command, and to the step
   *   below it, while the capture itself is the working folder.
   * Why: "." names no folder above it, so the case is only found from the
   *   whole path. The command makes one of every path it is given; the step
   *   must not rely on that.
   * Security/quality: The working folder is put back whatever happens.
   */
  async function inside(c: TestCase, judge: (here: string) => Promise<void>): Promise<void> {
    const back = process.cwd();
    process.chdir(c.path(folder));
    try {
      for (const here of ['.', './']) await judge(here);
    } finally {
      process.chdir(back);
    }
  }
  const steps = (here: string): ReturnType<typeof cases.checkProof> => cases.checkProof(JSON.parse(readFileSync(proof, 'utf8')) as Parameters<typeof cases.checkProof>[0], here);

  it('fits the proof as the working folder, given as "."', LIMIT, async () => {
    await inside(await sample.c.copy(), async (here) => {
      for (const lang of LANGS) {
        const r = await said(['case', 'verify-proof', proof, here], { lang });
        assert.equal(r.code, 0, `${here}: ${r.text}`);
      }
      const { ok, manifest } = await steps(here);
      assert.deepEqual([ok, manifest], [true, 'matches'], here);
    });
  });

  it('is refused with the path as the working folder, given as ".", if its manifest is a link', { ...LIMIT, skip: NO_LINKS }, async () => {
    const c = await sample.c.copy();
    const path = c.path(`${folder}/manifest.json`);
    exchange(path, 'link');
    await inside(c, async (here) => {
      for (const lang of LANGS) {
        const r = await said(['case', 'verify-proof', proof, here], { lang });
        assert.equal(r.code, 2, `${here}: ${r.text}`);
        saysNotReal(r.text.replaceAll(`/private${path}`, path), lang, [path]);
      }
      await assert.rejects(steps(here), (e: unknown) => e instanceof cases.CaseError && (e.reason as string) === 'not-real' && e.message.replace(`/private${path}`, path) === path, `the step itself: ${here}`);
    });
  });
});
