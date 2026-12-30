/**
 * What: Tests the words about key shares in plain form: when "case add" and
 *   "case migrate" refuse a capture with one, and which case gets the advice
 *   to use "case rekey" when "case check" or "case open" finds some.
 * Why: "It was not taken in" sounded as if only the share had been left out.
 *   And whoever has several encrypted cases must learn which one needs new
 *   keys; where the files do not tell, that has to be said instead.
 * Security/quality: The texts are written out here and not taken from the
 *   tool. Every output is searched for the values of the shares (see
 *   support/checksaid.ts); they are invented and open nothing. Refusals must
 *   write nothing. Temporary folders only, no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { type Lang, LANGS, said, times } from './support/checksaid.ts';
import { saveCapture, share, textOf } from './support/keyshares.ts';
import { cases, changed, contents, failure, newPath, ocflCase, reasonOf, removeAll, TestCase } from './support/signing.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 120_000 } as const;
after(removeAll);

/** What is said when a capture is not added, and when a case is not moved, up to the files. */
const NOT_ADDED = {
  de: 'Im Beleg-Ordner liegt mindestens ein Teilschlüssel einer Akte (oder eine Datei, die so aussieht). Der Beleg wurde deshalb nicht aufgenommen, denn aus der Ablage lässt sich nichts mehr löschen. Nehmen Sie die Datei heraus, bewahren Sie sie getrennt auf, und starten Sie noch einmal:',
  en: 'The capture folder holds at least one key share of a case (or a file that looks like one). The capture was therefore not added, because nothing can be deleted from the storage again. Take the file out, keep it in a separate place, and run the command again:',
} as const;
const NOT_MOVED = {
  de: 'In einem Beleg liegt mindestens ein Teilschlüssel einer Akte (oder eine Datei, die so aussieht). Es wurde nichts umgezogen, denn aus der neuen Ablage lässt sich nichts mehr löschen. Nehmen Sie die Datei heraus, bewahren Sie sie getrennt auf, und starten Sie noch einmal:',
  en: 'A capture holds at least one key share of a case (or a file that looks like one). Nothing was moved, because nothing can be deleted from the new storage again. Take the file out, keep it in a separate place, and run the command again:',
} as const;

/** The advice to use new keys for one case and for several; "loose" if no share is in a capture of the case. */
const REKEY = {
  de: {
    one: (id: string, loose: boolean) => `${loose ? 'Hat schon jemand anderes diesen Ordner bekommen, bringen' : 'Bringen'} Sie die verschlüsselte Akte ${id} mit case rekey auf neue Schlüssel.`,
    each: (ids: string, loose: boolean) => `${loose ? 'Hat schon jemand anderes diesen Ordner bekommen, bringen' : 'Bringen'} Sie jede dieser verschlüsselten Akten mit case rekey auf neue Schlüssel: ${ids}.`,
  },
  en: {
    one: (id: string, loose: boolean) => `${loose ? 'If someone else already got this folder, move' : 'Move'} the encrypted case ${id} to new keys with case rekey.`,
    each: (ids: string, loose: boolean) => `${loose ? 'If someone else already got this folder, move' : 'Move'} each of these encrypted cases to new keys with case rekey: ${ids}.`,
  },
} as const;
/** What is said if no file tells its case. */
const UNKNOWN = {
  de: (files: string) => `Zu welcher Akte diese Teile gehören, ist nicht erkennbar: ${files}. Wissen Sie, zu welcher Akte sie gehören, und hat schon jemand anderes diesen Ordner bekommen, bringen Sie diese Akte mit case rekey auf neue Schlüssel.`,
  en: (files: string) => `It cannot be told which case these shares belong to: ${files}. If you know which case they belong to, and someone else already got this folder, move that case to new keys with case rekey.`,
} as const;
/** What "case open" says of such files: the person may have passed on the case or the capture, not "this folder". */
const UNKNOWN_OPENED = {
  de: (files: string) => `Zu welcher Akte diese Teile gehören, ist nicht erkennbar: ${files}. Wissen Sie, zu welcher Akte sie gehören, und hat schon jemand anderes diese Akte oder den Beleg bekommen, bringen Sie die Akte, zu der die Teile gehören, mit case rekey auf neue Schlüssel.`,
  en: (files: string) => `It cannot be told which case these shares belong to: ${files}. If you know which case they belong to, and someone else already got this case or the capture, move the case the shares belong to to new keys with case rekey.`,
} as const;
/** What follows each advice to use new keys: what the old shares still open. */
const OLD_SHARES = {
  de: 'Die alten Teile öffnen dann die neue Akte nicht. Die alte verschlüsselte Akte und jede Kopie davon öffnen sie weiter: Prüfen Sie die neue Akte, und löschen Sie danach die alte überall (case destroy).',
  en: 'The old shares then do not open the new case. They still open the old encrypted case and every copy of it: check the new case, then delete the old one everywhere (case destroy).',
} as const;
/** What is said of a file that only looks like a share, up to its name. */
const LOOKS_LIKE = {
  de: 'Diese Datei sieht aus wie ein Teilschlüssel, aber ihre Angaben sind ungültig: ',
  en: 'This file looks like a key share, but its details are not valid: ',
} as const;
/** The words of "case check" for whoever got the folder. */
const THIS_FOLDER = { de: /diesen Ordner bekommen/u, en: /got this folder/u } as const;
/** An advice that does not say which case is meant. */
const NO_NAME = { de: /verschlüsselte Akte mit case rekey/u, en: /the encrypted case to new keys/u } as const;

let captures: string[] = [];
before(async () => {
  captures = await Promise.all([1, 2].map((n) => saveCapture(newPath('captures'), n)));
}, LIMIT);

/** A file that is a share, and one that only looks like one (test helper). */
const PLANTED = { 'a share': () => share(), 'a file that only looks like one': () => share({ k: 1 }) } as const;

/** Writes a file with the folders above it (test helper). */
function put(dir: string, name: string, content: Record<string, unknown>): void {
  mkdirSync(dirname(join(dir, name)), { recursive: true });
  writeFileSync(join(dir, name), textOf(content), { flag: 'wx' });
}

/**
 * What: Shows that a refusal has its sentence once, with the file at the end
 *   of the line, and not the sentence of the other command.
 * Why: "Not added" and "not moved" ask for the same next step, but say
 *   different things about what was done.
 * Security/quality: The file must be the last word, so the user finds it.
 */
function refusedWith(text: string, want: string, other: string, file: string): void {
  assert.deepEqual([times(text, want), times(text, other)], [1, 0], text);
  const line = text.split('\n').find((l) => l.includes(want)) as string;
  const named = line.slice(line.indexOf(want) + want.length).trim();
  assert.ok(named.endsWith(file) && !named.includes(' '), `only the file is named: ${named}`);
}

describe('a capture with a key share', () => {
  for (const [what, planted] of Object.entries(PLANTED)) {
    it(`is not added by "case add", which says so; without the file it is: ${what}`, LIMIT, async () => {
      for (const lang of LANGS) {
        const c = await TestCase.make('ocfl');
        const capture = await saveCapture(newPath('captures'), 3);
        put(capture, 'notes.txt', planted());
        const was = contents(c.dir);
        const r = await said(['case', 'add', c.dir, capture], { lang });
        assert.equal(r.code, 2, r.text);
        refusedWith(r.text, NOT_ADDED[lang], NOT_MOVED[lang], 'notes.txt');
        assert.deepEqual(changed(was, contents(c.dir)), [], 'nothing is written');
        assert.equal(reasonOf(await failure(ocflCase.importCapture(c.dir, capture, { copied: true }), 'adding')), 'key-share');
        // The advice: take the file out and run the command again.
        renameSync(join(capture, 'notes.txt'), newPath('aside.txt'));
        const again = await said(['case', 'add', c.dir, capture], { lang });
        assert.equal(again.code, 0, again.text);
      }
    });

    it(`keeps "case migrate" from moving anything, which says so; without the file the case moves: ${what}`, LIMIT, async () => {
      for (const lang of LANGS) {
        const c = await TestCase.make('folder');
        await cases.addToCase(c.dir, captures[0] as string);
        const file = `${basename(captures[0] as string)}/notes.txt`;
        put(c.dir, file, planted());
        const was = contents(c.dir);
        const [target, empty] = [newPath('moved'), newPath('empty')];
        mkdirSync(empty);
        for (const to of [target, empty]) {
          const r = await said(['case', 'migrate', c.dir, to], { lang });
          assert.equal(r.code, 2, r.text);
          refusedWith(r.text, NOT_MOVED[lang], NOT_ADDED[lang], 'notes.txt');
        }
        assert.deepEqual([existsSync(target), readdirSync(empty), changed(was, contents(c.dir))], [false, [], []], 'nothing is made or changed');
        assert.equal(reasonOf(await failure(ocflCase.importLegacyCase(c.dir, newPath('moved')), 'the move')), 'key-share-move');
        rmSync(c.path(file));
        const again = await said(['case', 'migrate', c.dir, target], { lang });
        assert.equal(again.code, 0, again.text);
      }
    });
  }
});

/** Where files with shares lie: beside the storage, or in a stored capture. */
type Where = 'loose' | 'in a capture';

/**
 * What: A case whose folder, or whose one capture, holds these files.
 * Why: The advice is another one for each place.
 * Security/quality: Files in a capture are stored as a step of their own, as
 *   no command takes them in.
 */
async function holding(files: Readonly<Record<string, Record<string, unknown>>>, where: readonly Where[]): Promise<TestCase> {
  const c = await TestCase.make('ocfl');
  const capture = captures[0] as string;
  await ocflCase.importCapture(c.dir, capture, { copied: true });
  const { captureId } = JSON.parse(readFileSync(join(capture, 'manifest.json'), 'utf8')) as { captureId: string };
  if (where.includes('in a capture')) await (await ocflCase.readOcflCase(c.dir)).store.commitCapture(captureId, new Map(Object.entries(files).map(([name, content]) => [`${basename(capture)}/${name}`, new TextEncoder().encode(textOf(content))])), new Date());
  if (where.includes('loose')) for (const [name, content] of Object.entries(files)) put(c.dir, name, content);
  return c;
}

/** The text of "case check", which must pass (test helper). */
async function checked(c: TestCase, lang: Lang): Promise<string> {
  const r = await said(['case', 'check', c.dir], { lang });
  assert.equal(r.code, 0, r.text);
  return r.text;
}

/** The identifier of the case a share belongs to (test helper). */
const idOf = (s: Record<string, unknown>): string => s['caseId'] as string;
/** How often the word for new keys is said (test helper). */
const rekeys = (text: string): number => times(text, 'case rekey');

const PLACES: ReadonlyArray<readonly [what: string, where: readonly Where[], loose: boolean]> = [
  ['loose', ['loose'], true],
  ['in a capture', ['in a capture'], false],
  ['loose and in a capture', ['loose', 'in a capture'], false],
];

describe('the advice of "case check" to use new keys', () => {
  for (const [what, where, loose] of PLACES) {
    it(`names the one encrypted case the shares belong to, also with two keys: ${what}`, LIMIT, async () => {
      const [a, b] = [share(), share()];
      // One case that got new keys before has shares of two keys.
      for (const files of [{ 'a.json': a }, { 'a.json': a, 'b.json': { ...b, caseId: a['caseId'] } }]) {
        const c = await holding(files, where);
        for (const lang of LANGS) {
          const text = await checked(c, lang);
          assert.equal(times(text, `${REKEY[lang].one(idOf(a), loose)} ${OLD_SHARES[lang]}`), 1, text);
          assert.equal(rekeys(text), 1, text);
          assert.doesNotMatch(text, NO_NAME[lang]);
        }
      }
    });

    it(`names each of several encrypted cases once: ${what}`, LIMIT, async () => {
      const [a, b] = [share(), share()];
      const c = await holding({ 'a.json': a, 'b.json': b }, where);
      for (const lang of LANGS) {
        const text = await checked(c, lang);
        // The order of the cases is not fixed.
        const found = [[a, b], [b, a]].map((order) => times(text, `${REKEY[lang].each(order.map(idOf).join(', '), loose)} ${OLD_SHARES[lang]}`));
        assert.deepEqual(found.sort(), [0, 1], text);
        assert.equal(rekeys(text), 1, text);
        assert.doesNotMatch(text, NO_NAME[lang]);
      }
    });
  }

  for (const place of ['loose', 'in a capture'] as const) {
    it(`says that the case cannot be told if no file names one: ${place}`, LIMIT, async () => {
      const c = await holding({ 'odd-a.json': share({ k: 1 }), 'odd-b.json': share({ k: 1 }) }, [place]);
      for (const lang of LANGS) {
        const text = await checked(c, lang);
        const [start, rest] = UNKNOWN[lang]('<files>').split('<files>') as [string, string];
        const lines = text.split('\n').filter((l) => l.includes(start));
        assert.equal(lines.length, 1, text);
        const line = lines[0] as string;
        const from = line.indexOf(start) + start.length;
        assert.ok(line.includes(`${rest} ${OLD_SHARES[lang]}`), text);
        const files = line.slice(from, line.indexOf(rest)).split(', ').map((f) => basename(f)).sort();
        assert.deepEqual(files, ['odd-a.json', 'odd-b.json'], line);
        assert.equal(rekeys(text), 1, text);
        assert.doesNotMatch(text, NO_NAME[lang]);
      }
    });
  }

  for (const [what, where, loose] of PLACES) {
    it(`names the case that can be told, then the files whose case cannot be told: ${what}`, LIMIT, async () => {
      const known = share();
      const c = await holding({ 'known.json': known, 'odd.json': share({ k: 1 }) }, where);
      for (const lang of LANGS) {
        const text = await checked(c, lang);
        const all = text.split('\n');
        const [start, rest] = UNKNOWN[lang]('<files>').split('<files>') as [string, string];
        const advice = all.findIndex((l) => l.includes(REKEY[lang].one(idOf(known), loose)));
        const unknown = all.findIndex((l) => l.includes(start));
        // A line of its own, below the advice for the case that is known.
        assert.ok(advice >= 0 && unknown > advice, text);
        assert.deepEqual([times(text, REKEY[lang].one(idOf(known), loose)), times(text, start), rekeys(text)], [1, 1, 2], text);
        const line = all[unknown] as string;
        assert.ok(line.includes(rest), text);
        // The file once for each place it is in, and never the valid one.
        const files = line.slice(line.indexOf(start) + start.length, line.indexOf(rest)).split(', ').map((f) => basename(f));
        assert.deepEqual(files, where.map(() => 'odd.json'), line);
        // What the old shares still open is said once, after both.
        assert.equal(times(text, OLD_SHARES[lang]), 1, text);
        assert.ok(text.indexOf(OLD_SHARES[lang]) > text.indexOf(rest), text);
        assert.doesNotMatch(text, NO_NAME[lang]);
        const lines = all.filter((l) => l.includes(LOOKS_LIKE[lang]));
        assert.equal(lines.length, where.length, text);
        for (const l of lines) assert.deepEqual([l.trim().endsWith('odd.json'), l.includes('known.json')], [true, false], l);
      }
    });
  }

  it('is not given without key shares', LIMIT, async () => {
    const c = await holding({}, []);
    for (const lang of LANGS) assert.equal(rekeys(await checked(c, lang)), 0);
  });
});

describe('the advice of "case open" about files that name no case', () => {
  it('says so and speaks of new keys only for whoever knows the case', LIMIT, async () => {
    const c = await TestCase.make('folder');
    await cases.addToCase(c.dir, captures[0] as string);
    put(c.dir, `${basename(captures[0] as string)}/odd.json`, share({ k: 1 }));
    const locked = newPath('locked');
    const made = await said(['case', 'encrypt', c.dir, locked, '--passphrase', 'env:PP']);
    assert.equal(made.code, 0, made.text);
    for (const lang of LANGS) {
      const r = await said(['case', 'open', locked, newPath('opened'), '--passphrase', 'env:PP'], { lang });
      assert.equal(r.code, 0, r.text);
      const [start, rest] = UNKNOWN_OPENED[lang]('<files>').split('<files>') as [string, string];
      const lines = r.text.split('\n').filter((l) => l.includes(start));
      assert.equal(lines.length, 1, r.text);
      assert.match(lines[0] as string, /odd\.json/u);
      // The sentences may stand on lines of their own.
      assert.equal(times(r.text, `${rest} ${OLD_SHARES[lang]}`), 1, r.text);
      assert.equal(rekeys(r.text), 1, r.text);
      assert.doesNotMatch(r.text, THIS_FOLDER[lang]);
      assert.doesNotMatch(r.text, NO_NAME[lang]);
    }
  });
});
