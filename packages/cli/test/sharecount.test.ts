/**
 * What: Tests the number of key shares that "case init" and "case encrypt"
 *   name for a new encrypted case, as "needed/made".
 * Why: Whoever hands out shares plans with this number. If it counts only the
 *   holders, shares in plain form are forgotten and later missing or found by
 *   the wrong person.
 * Security/quality: The number is compared with what was really written: the
 *   sealed shares in the case and the plain files beside it. The shares open
 *   only a test case, and their values are looked for in all output. Keys are
 *   made for the run; no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { assertNoShareValue, rememberShare } from './support/keyshares.ts';
import { useTestLibraries } from './support/testlibs.ts';
import { command, LANGS } from './support/told.ts';

useTestLibraries('signing', 'passphrases');
// Loaded after the fast libraries are in place (see testlibs.ts).
const { generateHybridIdentity, identityToRecipient } = await import('age-encryption');

const LIMIT = { timeout: 120_000 } as const;
const root = mkdtempSync(join(tmpdir(), 'ptp-sharecount-'));
after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

let count = 0;
/** A path that does not exist yet, below the folder of this run (test helper). */
const fresh = (name: string): string => join(root, `${++count}-${name}`);

/** Who gets a share: how many are needed, how many people, how many plain files. No two numbers a wrong count could give are the same as the right one. */
const SPLITS = [
  { what: 'holders only', needed: 2, holders: 3, plain: 0 },
  { what: 'plain files only', needed: 2, holders: 0, plain: 3 },
  { what: 'one holder and two plain files', needed: 2, holders: 1, plain: 2 },
  { what: 'two holders and one plain file', needed: 2, holders: 2, plain: 1 },
] as const;

/** Recipients of three holders. */
let holders: string[] = [];
/** An unencrypted case to be encrypted. */
const plain = fresh('plain');
before(async () => {
  holders = await Promise.all([1, 2, 3].map(async () => identityToRecipient(await generateHybridIdentity())));
  const made = await command(['case', 'init', plain], fresh('settings'));
  assert.equal(made.code, 0, made.text);
}, LIMIT);

/** The commands that make an encrypted case with key shares. */
const COMMANDS = { init: (target: string) => ['case', 'init', target], encrypt: (target: string) => ['case', 'encrypt', plain, target] } as const;

/** The words before the number, in both languages. */
const NUMBER = { de: /Teilschlüssel (\d+\/\d+)/gu, en: /key shares (\d+\/\d+)/gu } as const;

describe('the number of key shares of a new encrypted case', () => {
  for (const [name, args] of Object.entries(COMMANDS)) {
    for (const { what, needed, holders: people, plain: files } of SPLITS) {
      it(`case ${name} counts all of them: ${what}`, LIMIT, async () => {
        const all = people + files;
        for (const lang of LANGS) {
          const [target, out] = [fresh('new'), fresh('shares')];
          const r = await command([...args(target), '--shares', String(needed), ...holders.slice(0, people).flatMap((h) => ['--holder', h]), ...(files === 0 ? [] : ['--plain-shares', String(files), '--shares-out', out])], fresh('settings'), { lang });
          assert.equal(r.code, 0, r.text);
          // What was really made: one sealed share per holder, and the plain files.
          assert.equal(people === 0 ? 0 : readdirSync(join(target, 'shares')).length, people);
          const written = files === 0 ? [] : readdirSync(out).map((n) => JSON.parse(rememberShare(readFileSync(join(out, n), 'utf8'))) as { k: number; n: number });
          assert.deepEqual(written.map((s) => [s.k, s.n]), Array.from({ length: files }, () => [needed, all]), 'the files say the same');
          assertNoShareValue(r.text);
          assert.deepEqual([...r.text.matchAll(NUMBER[lang])].map((m) => m[1]), [`${needed}/${all}`], `${lang}: ${r.text}`);
        }
      });
    }
  }
});
