/**
 * What: Tests that "case check" names key shares in plain form also in a case
 *   it cannot read, in both layouts; that a folder which is no case is never
 *   searched; and that the advice about shares can be followed without harm.
 * Why: A damaged case is the one people pass on to get help. Shares in it go
 *   along unseen. But a folder named by mistake may be somebody's whole home
 *   folder, and nobody asked to search that.
 * Security/quality: The shares are invented, and every output is searched for
 *   their values (see support/checksaid.ts). Temporary folders only, no
 *   network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { checkEvent, LANGS, said, times } from './support/checksaid.ts';
import { watched } from './support/journalfs.ts';
import { ordered, saveCapture, share, type ShareSearch, textOf } from './support/keyshares.ts';
import { caseOps, type Layout, newPath, NO_LINKS, ocfl, ocflCase, removeAll, TestCase } from './support/signing.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 120_000 } as const;
after(removeAll);

const COUNT = {
  de: (found: number, needed: number) => `vorhanden: ${found}, nötig: ${needed}.`,
  en: (found: number, needed: number) => `found: ${found}, needed: ${needed}.`,
} as const;
const FILES = ['deep/second.json', 'first.json'] as const;

/** Writes a file, with the folders above it (test helper). */
function put(dir: string, name: string, content: Record<string, unknown>): void {
  mkdirSync(dirname(join(dir, name)), { recursive: true });
  writeFileSync(join(dir, name), textOf(content), { flag: 'wx' });
}

/** Puts two shares of one key into a folder and gives their case and key (test helper). */
function plant(dir: string): { caseId: string; caseKeySha256: string } {
  const [a, b] = [share({ k: 2 }), share({ k: 2, index: 2 })];
  put(dir, FILES[0], a);
  put(dir, FILES[1], { ...b, caseId: a['caseId'], caseKeySha256: a['caseKeySha256'] });
  return { caseId: a['caseId'] as string, caseKeySha256: a['caseKeySha256'] as string };
}

const noJson = (c: TestCase): void => writeFileSync(c.path('case.json'), '{ "caseId": ');
/** What keeps a case from being read. */
const UNREAD: ReadonlyArray<readonly [what: string, layout: Layout, spoil: (c: TestCase) => void | Promise<void>]> = [
  ['the case log has lost its first version', 'ocfl', async (c) => rmSync(join(await c.logObject(), 'v1'), { recursive: true })],
  ['the inventory of the case log is no JSON', 'ocfl', async (c) => writeFileSync(join(await c.logObject(), 'inventory.json'), '{')],
  ['case.json is no JSON', 'ocfl', noJson],
  ['the case is marked as not complete', 'ocfl', (c) => writeFileSync(c.path('.incomplete'), '')],
  ['the folder of the storage is gone', 'ocfl', (c) => rmSync(c.path(ocfl.OCFL_FOLDER), { recursive: true })],
  ['a line of the case log was changed', 'folder', (c) => writeFileSync(c.path('case-log.jsonl'), readFileSync(c.path('case-log.jsonl'), 'utf8').replace('"action":"opened"', '"action":"note"'))],
  ['case.json is no JSON', 'folder', noJson],
];

describe('key shares in a case that cannot be read', () => {
  for (const [what, layout, spoil] of UNREAD) {
    it(`are named all the same, in words and as JSON: ${what} (${layout})`, LIMIT, async () => {
      const c = await TestCase.make(layout, { lines: 2 });
      await spoil(c);
      const without = await checkEvent(c.dir);
      assert.deepEqual([without.code, Object.hasOwn(without.event, 'keyShares')], [1, false], 'nothing is said without shares');
      const { caseId, caseKeySha256 } = plant(c.dir);
      const { code, event } = await checkEvent(c.dir);
      assert.equal(code, 1, 'the case stays damaged');
      assert.ok(event['keyShares'] !== undefined, `the event has "keyShares": ${JSON.stringify(event)}`);
      assert.deepEqual(ordered(event['keyShares'] as ShareSearch).groups, [{ caseId, keySha256: caseKeySha256, parts: 2, needed: 2, enough: true, files: [...FILES] }]);
      for (const lang of LANGS) {
        const r = await said(['case', 'check', c.dir], { lang });
        assert.equal(r.code, 1, r.text);
        for (const x of [caseId, ...FILES, COUNT[lang](2, 2)]) assert.ok(r.text.includes(x), `${x}: ${r.text}`);
      }
    });
  }
});

/** Folders that are no case, as case.json is no ordinary file there. */
const NO_CASE: ReadonlyArray<readonly [what: string, make: (dir: string) => void, skip: string | false]> = [
  ['there is no case.json', () => undefined, false],
  ['case.json is a folder', (dir) => mkdirSync(join(dir, 'case.json')), false],
  ['case.json is a link to a file', (dir) => {
    writeFileSync(`${dir}-elsewhere.json`, '{}');
    symlinkSync(`${dir}-elsewhere.json`, join(dir, 'case.json'));
  }, NO_LINKS],
];

describe('a folder that is no case', () => {
  for (const [what, make, skip] of NO_CASE) {
    it(`is not searched for key shares: ${what}`, { ...LIMIT, skip }, async () => {
      const dir = newPath('no-case');
      mkdirSync(dir);
      make(dir);
      plant(dir);
      const { steps, value, error } = await watched(dir, {}, () => caseOps.checkAnyCase(dir));
      assert.equal(error, undefined);
      assert.deepEqual([value?.ok, value?.keyShares], [false, undefined]);
      assert.deepEqual(steps.filter((s) => s.path === FILES[1] || s.path.startsWith('deep')), [], 'not a file or folder of it is read');
      const { code, event } = await checkEvent(dir);
      assert.deepEqual([code, Object.hasOwn(event, 'keyShares')], [1, false]);
      for (const lang of LANGS) {
        const { text } = await said(['case', 'check', dir], { lang });
        assert.doesNotMatch(text, /first\.json|second\.json|Teilschlüssel|key share/iu);
      }
    });
  }
});

describe('the advice about key shares in a case', () => {
  /** The files the advice names, taken from the words themselves (test helper). */
  const TAKE_OUT = { de: /Nehmen Sie diese Dateien aus dem Ordner: (.*?)\. Bewahren Sie die Teile getrennt voneinander auf\./gu, en: /Take these files out of the folder: (.*?)\. Keep the shares apart from each other\./gu } as const;

  /** A case with a capture that holds a file, stored as a step of its own as no command takes it in (test helper). */
  async function holding(content: Record<string, unknown>): Promise<TestCase> {
    const c = await TestCase.make('ocfl');
    const capture = await saveCapture(newPath('captures'));
    await ocflCase.importCapture(c.dir, capture, { copied: true });
    const { captureId } = JSON.parse(readFileSync(join(capture, 'manifest.json'), 'utf8')) as { captureId: string };
    await (await ocflCase.readOcflCase(c.dir)).store.commitCapture(captureId, new Map([[`${basename(capture)}/notes.txt`, new TextEncoder().encode(textOf(content))]]), new Date());
    return c;
  }

  for (const [what, odd] of [['shares', false], ['files that only look like shares', true]] as const) {
    it(`names only the loose files to take out, and following it leaves the case whole: ${what}`, LIMIT, async () => {
      const content = (): Record<string, unknown> => share(odd ? { k: 1 } : {});
      for (const lang of LANGS) {
        const c = await holding(content());
        const loose = ['part-a.json', 'deep/part-b.json'];
        for (const name of loose) put(c.dir, name, content());
        const { code, text } = await said(['case', 'check', c.dir], { lang });
        assert.equal(code, 0, text);
        assert.match(text, /ocfl\/\S+\/notes\.txt/u, 'the file in the capture is named, too');
        const named = [...text.matchAll(TAKE_OUT[lang])].map((m) => (m[1] as string).split(', ').sort());
        assert.deepEqual(named, [[...loose].sort()], text);
        for (const name of named.flat()) renameSync(join(c.dir, ...name.split('/')), newPath('taken-out.json'));
        const again = await said(['case', 'check', c.dir], { lang });
        assert.equal(again.code, 0, again.text);
        assert.equal([...again.text.matchAll(TAKE_OUT[lang])].length, 0, 'nothing is left to take out');
      }
    });
  }

  it('says how many shares were found and how many are needed, also for one', LIMIT, async () => {
    for (const layout of ['folder', 'ocfl'] as const) {
      const c = await TestCase.make(layout);
      put(c.dir, 'only.json', share({ k: 2 }));
      for (const lang of LANGS) {
        const { text } = await said(['case', 'check', c.dir], { lang });
        assert.equal(times(text, COUNT[lang](1, 2)), 1, text);
        assert.doesNotMatch(text, /1 verschiedene|1 different/u);
      }
    }
  });
});
