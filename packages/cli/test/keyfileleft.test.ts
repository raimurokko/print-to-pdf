/**
 * What: Tests what is said when making a signing key fails and its file,
 *   casekey/signing.age, cannot be removed again: "case init" sends the user
 *   to a new folder, "case sign" says to put the file aside. In both
 *   languages, and the advice is then followed.
 * Why: Both leave the same file behind, but a new case has no event yet:
 *   putting the file aside and signing leads nowhere there.
 * Security/quality: The failures are passed in by code, never through an
 *   option of the tool, and each must have been met. Temporary folders and
 *   settings only, no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import type { RunHooks } from '../src/run.ts';
import { type Lang, LANGS, said, times } from './support/checksaid.ts';
import { failure, KEY_FILE, LAYOUTS, newPath, type Point, REAL_FS, reasonOf, removeAll, type SignFs, TestCase } from './support/signing.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 120_000 } as const;
after(removeAll);

/** What a new case is told, word for word: where it is, and why it failed. */
const LEFT = {
  de: (dir: string, why: string) => `Das Anlegen der Akte wurde abgebrochen. Sie hat noch kein Ereignis. Die Datei casekey/signing.age ließ sich nicht wieder entfernen. Mit ihr wurde nichts signiert. Bitte die Akte in einem neuen Ordner neu anlegen: ${dir}: ${why}`,
  en: (dir: string, why: string) => `Making the case was cut short. It has no event yet. The file casekey/signing.age could not be removed again. Nothing was signed with it. Please make the case anew in a new folder: ${dir}: ${why}`,
} as const;
/** What a case with events is told, up to the file and the reason. */
const PUT_ASIDE = {
  de: 'Nur wenn die Akte sicher nie signiert war: Legen Sie die Datei beiseite und starten Sie case sign noch einmal:',
  en: 'Only if the case was surely never signed: put the file aside and run case sign again:',
} as const;

const WHY = 'ENOSPC: no space left on device, injected';

/** Where making the key fails, once its file is there. */
const FAILS = ['after the key file was written', 'at the point sign-key-written', 'at the point sign-statement-made'] as const;

/**
 * What: Lets making a key fail at one place, and the removal of the key file
 *   as well; "hit" counts how often each was met.
 * Why: Only both together leave the file behind.
 * Security/quality: All other steps are the real ones. The file is removed
 *   neither before nor after the error, as if it were locked.
 */
function failing(what: (typeof FAILS)[number]): { hooks: { fs: SignFs; pause: (at: Point) => Promise<void> }; hit: { failed: number; kept: number } } {
  const hit = { failed: 0, kept: 0 };
  const fail = (): never => {
    hit.failed += 1;
    throw Object.assign(new Error(WHY), { code: 'ENOSPC' });
  };
  const fs: SignFs = {
    ...REAL_FS,
    writeFileSync: (path, data, options) => {
      REAL_FS.writeFileSync(path, data, options);
      if (what === FAILS[0]) fail();
    },
    rmSync: () => {
      hit.kept += 1;
      throw Object.assign(new Error('EBUSY: injected'), { code: 'EBUSY' });
    },
  };
  return { hooks: { fs, pause: async (at) => (what === `at the point ${at}` ? fail() : undefined) }, hit };
}

/** Runs a command that must fail with exit code 2 with both failures met, and gives its text (test helper). */
async function fails(c: TestCase, args: readonly string[], what: (typeof FAILS)[number], lang: Lang): Promise<string> {
  const { hooks, hit } = failing(what);
  const r = await said([...args, '--signing-passphrase', 'env:SP'], { lang, env: c.env, hooks: { sign: hooks } satisfies RunHooks });
  assert.deepEqual(hit, { failed: 1, kept: 1 }, `both failures were met: ${r.text}`);
  assert.equal(r.code, 2, r.text);
  assert.equal(c.hasKeyFile, true, 'the key file is still there');
  return r.text;
}

describe('making a signing key fails, and its file cannot be removed again', () => {
  for (const what of FAILS) {
    it(`"case init" says to make the case anew in a new folder, with the reason, and that works: ${what}`, LIMIT, async () => {
      for (const lang of LANGS) {
        const c = new TestCase('ocfl');
        const text = await fails(c, ['case', 'init', c.dir], what, lang);
        assert.equal(times(text, LEFT[lang](c.dir, WHY)), 1, text);
        assert.equal(times(text, PUT_ASIDE[lang]), 0, text);
        assert.doesNotMatch(text, /case sign/u);
        const fresh = join(c.base, 'anew');
        const again = await said(['case', 'init', fresh, '--signing-passphrase', 'env:SP'], { lang, env: c.env });
        assert.equal(again.code, 0, again.text);
        const check = await said(['case', 'check', fresh], { env: c.env });
        assert.equal(check.code, 0, check.text);
      }
    });

    it(`"case sign" says to put the file aside and to sign again, and that works: ${what}`, LIMIT, async () => {
      for (const lang of LANGS) {
        const c = await TestCase.make('ocfl', { lines: 2 });
        const text = await fails(c, ['case', 'sign', c.dir], what, lang);
        assert.equal(times(text, `${PUT_ASIDE[lang]} ${c.path(KEY_FILE)}: ${WHY}`), 1, text);
        for (const words of [LEFT.de(c.dir, WHY), LEFT.en(c.dir, WHY)]) assert.equal(times(text, words), 0, text);
        renameSync(c.path(KEY_FILE), newPath('put-aside.age'));
        const again = await said(['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'], { lang, env: c.env });
        assert.equal(again.code, 0, again.text);
        const check = await said(['case', 'check', c.dir], { env: c.env });
        assert.equal(check.code, 0, check.text);
      }
    });

    for (const layout of LAYOUTS) {
      it(`the reasons differ for programs, too: ${what} (${layout})`, LIMIT, async () => {
        const fresh = new TestCase(layout);
        assert.equal(reasonOf(await failure(fresh.init({ signed: true, hooks: failing(what).hooks }), 'case init')), 'init-key-left');
        const used = await TestCase.make(layout, { lines: 2 });
        assert.equal(reasonOf(await failure(used.sign({ hooks: failing(what).hooks }), 'case sign')), 'cut-short');
        assert.deepEqual([fresh.hasKeyFile, used.hasKeyFile], [true, true]);
      });
    }
  }

  it('"case init" does not speak of the file if it could be removed', LIMIT, async () => {
    for (const lang of LANGS) {
      const c = new TestCase('ocfl');
      const { hooks } = failing('at the point sign-key-written');
      const r = await said(['case', 'init', c.dir, '--signing-passphrase', 'env:SP'], { lang, env: c.env, hooks: { sign: { ...hooks, fs: REAL_FS } } });
      assert.equal(r.code, 2, r.text);
      assert.equal(existsSync(c.path(KEY_FILE)), false);
      assert.doesNotMatch(r.text, /signing\.age/u);
    }
  });
});
