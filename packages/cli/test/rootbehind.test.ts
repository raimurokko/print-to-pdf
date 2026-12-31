/**
 * What: Tests a case in which the inventory at the top of a stored object is
 *   two or more versions behind, while every version is there and whole. The
 *   check and the commands that write say that newer version folders are
 *   there, tell the user to wait or to copy again, and change nothing. The
 *   same holds if a newer version folder is still empty.
 * Why: A synchronised folder or a copy that is not finished leaves this. The
 *   words for a damaged step would send the user to an older backup, which
 *   cannot hold the newer events, and those would be lost.
 * Security/quality: The state is made on a copy, from files the tool wrote.
 *   Bringing the two files up to date by hand, as a finished sync does, must
 *   give the whole case back. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdirSync, readdirSync, readFileSync, rmdirSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { ocflDigest, ocflObjectPath, sidecarText } from '@print-to-pdf/core';
import { checkEvent, type Lang, LANGS, PASSED, said } from './support/checksaid.ts';
import { saysExactly } from './support/exacttext.ts';
import { saveCapture } from './support/keyshares.ts';
import { changed, contents, newPath, ocfl, ocflCase, removeAll, ROOT_INVENTORY, TestCase } from './support/signing.ts';

const { addCustodyEvent } = await import('../src/custody.ts');

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 180_000 } as const;

/** The whole message for an object. */
const NEWER: Readonly<Record<Lang, (object: string) => string>> = {
  de: (object) => `In der Ablage liegen neuere Versions-Ordner, die im Inhaltsverzeichnis (inventory.json) noch fehlen. Vielleicht ist ein Abgleich oder eine Kopie nicht fertig. Warten Sie, bis alles fertig ist, oder kopieren Sie die Akte noch einmal vollständig. Hilft das nicht, löschen Sie nichts, und vergleichen Sie die Akte mit einer anderen Kopie. Einer älteren Sicherung fehlen vielleicht die neueren Ereignisse. Betroffen: ${object}`,
  en: (object) => `The storage holds newer version folders that its index (inventory.json) does not name yet. A sync or a copy may not be finished. Wait until it is finished, or copy the case again in full. If that does not help, delete nothing and compare the case with another copy. An older backup may lack the newer events. Affected: ${object}`,
};
/** What must not be said: that a step is damaged, that a backup helps, or that a capture is to be added again. */
const NEVER = /nur teilweise gespeichert|only partly saved|aus einer Sicherung|from a backup|case add/u;

/** The advice for a sync or a copy that is not finished. */
const WAIT = /Warten Sie|noch einmal vollständig|Wait until|copy the case again/u;

let captures: string[] = [];
/** A case with two captures, each taken in before a note, and two further lines in the chain of the first; signed from the start, and never signed. */
let signed: TestCase;
let plain: TestCase;

before(async () => {
  captures = await Promise.all([1, 2, 3].map((n) => saveCapture(newPath('captures'), n)));
  for (const withKey of [true, false]) {
    const c = await TestCase.make('ocfl', { signed: withKey });
    await ocflCase.importCapture(c.dir, captures[0] as string, { copied: true });
    for (const note of ['first look', 'second look']) await addCustodyEvent(firstOf(c), { action: 'note', note }, new Date(), undefined, ocflCase.ocflRecordChainHead);
    await ocflCase.importCapture(c.dir, captures[1] as string, { copied: true });
    await c.note();
    if (withKey) signed = c;
    else plain = c;
  }
}, LIMIT);
after(removeAll);

/**
 * What: The path of the first capture in a case.
 * Why: Commands take a capture by its path.
 * Security/quality: Pure.
 */
const firstOf = (c: TestCase): string => join(c.dir, basename(captures[0] as string));

/**
 * What: The folder of the object of the first capture, also once it is taken
 *   out of the case.
 * Why: A capture that was taken out keeps its object.
 * Security/quality: The identifier comes from the capture itself, not from the
 *   case that is tested.
 */
async function captureObject(c: TestCase): Promise<string> {
  const { captureId } = JSON.parse(readFileSync(join(captures[0] as string, 'manifest.json'), 'utf8')) as { captureId: string };
  return join(c.dir, ocfl.OCFL_FOLDER, ...(await ocflObjectPath(`urn:uuid:${captureId}`)).split('/'));
}

/**
 * What: The number of the newest version of an object.
 * Why: Each state is made from it.
 * Security/quality: Counts the folders, so it only holds without a gap.
 */
const newestOf = (object: string): number => readdirSync(object).filter((n) => /^v\d+$/u.test(n)).length;

/**
 * What: Puts the two files at the top of an object to those of the version
 *   that many before the newest one; 0 brings them up to date.
 * Why: A sync that has these two files still to do leaves exactly this.
 * Security/quality: The bytes are the ones the version holds. No version is
 *   touched.
 */
function rootBack(object: string, by: number): void {
  const newest = newestOf(object);
  assert.ok(newest - by >= 1, `the object has only ${newest} versions`);
  for (const name of ROOT_INVENTORY) writeFileSync(join(object, name), readFileSync(join(object, `v${newest - by}`, name)));
}

/**
 * What: Shows that the check names the one object, with the right advice, in
 *   both languages and as JSON.
 * Why: People follow the words, programs the fields; both must say the same.
 * Security/quality: The whole case is compared before and after, as a check
 *   only reads.
 */
async function checkNames(c: TestCase, object: string): Promise<void> {
  const before = contents(c.dir);
  const { code, event } = await checkEvent(c.dir);
  assert.deepEqual([code, event['ok'], event['newerSteps']], [1, false, [object]], JSON.stringify(event));
  for (const field of ['damagedStep', 'begunIn', 'begunStep', 'logMissing', 'unreadable']) assert.equal(Object.hasOwn(event, field), false, `${field}: ${JSON.stringify(event)}`);
  for (const lang of LANGS) {
    const r = await said(['case', 'check', c.dir], { lang });
    assert.equal(r.code, 1, r.text);
    saysExactly(r.text, '', NEWER[lang](object));
    assert.doesNotMatch(r.text, NEVER);
    assert.doesNotMatch(r.text, PASSED);
  }
  assert.deepEqual(changed(before, contents(c.dir)), [], 'the check only reads');
}

/**
 * What: Shows that a command is refused with the whole message, in both
 *   languages.
 * Why: A new version on top of an old inventory would replace a newer one.
 * Security/quality: The whole case is compared after each run.
 */
async function refusedAt(c: TestCase, args: readonly string[], object: string): Promise<void> {
  const before = contents(c.dir);
  for (const lang of LANGS) {
    const r = await said(args, { lang });
    assert.equal(r.code, 2, `${args.join(' ')}: ${r.text}`);
    saysExactly(r.text, '', NEWER[lang](object));
    assert.doesNotMatch(r.text, NEVER);
    assert.deepEqual(changed(before, contents(c.dir)), [], `${args.join(' ')}: nothing is written`);
  }
}

/** The commands that add a line or a statement to the case log, none of them to the chain of a capture. */
const WRITING: Readonly<Record<string, (c: TestCase) => readonly string[]>> = {
  'case note': (c) => ['case', 'note', c.dir, '--note', 'afterwards'],
  'case sign': (c) => ['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'],
  'case hand-over': (c) => ['case', 'hand-over', c.dir, '--to', 'Court'],
  'case remove': (c) => ['case', 'remove', c.dir, basename(captures[0] as string)],
};

describe('a case log whose inventory at the top is further behind than a stopped run leaves it', () => {
  for (const kind of ['signed', 'never signed'] as const) for (const by of [2, 3]) {
    it(`is not written to, and the check says what to do; brought up to date, it is whole (${kind}, ${by} versions behind)`, LIMIT, async () => {
      const whole = kind === 'signed' ? signed : plain;
      const c = await whole.copy();
      assert.equal((await said(['case', 'check', c.dir])).code, 0, 'whole at the start');
      const object = await c.logObject();
      rootBack(object, by);
      await checkNames(c, object);
      for (const args of Object.values(WRITING)) await refusedAt(c, args(c), object);
      rootBack(object, 0);
      const check = await said(['case', 'check', c.dir]);
      assert.equal(check.code, 0, check.text);
      assert.deepEqual((await c.state()).lines, (await whole.state()).lines, 'every event is there');
      const note = await said(['case', 'note', c.dir, '--note', 'afterwards']);
      assert.equal(note.code, 0, note.text);
    });
  }

  it('one version behind is a step that was cut short, as before', LIMIT, async () => {
    const c = await plain.copy();
    rootBack(await c.logObject(), 1);
    const { code, event } = await checkEvent(c.dir);
    assert.deepEqual([code, Object.hasOwn(event, 'newerSteps'), event['begunStep']], [1, false, true], JSON.stringify(event));
    const note = await said(['case', 'note', c.dir, '--note', 'afterwards']);
    assert.equal(note.code, 0, note.text);
    assert.equal((await said(['case', 'check', c.dir])).code, 0);
  });

  it('is damage, and gets no advice to wait, if one of the newer versions is not whole', LIMIT, async () => {
    const c = await plain.copy();
    const object = await c.logObject();
    const newest = newestOf(object);
    rootBack(object, 2);
    writeFileSync(join(object, `v${newest}`, 'inventory.json'), '{}');
    const before = contents(c.dir);
    assert.equal((await checkEvent(c.dir)).code, 1);
    const note = await said(['case', 'note', c.dir, '--note', 'afterwards']);
    assert.equal(note.code, 2, note.text);
    assert.deepEqual(changed(before, contents(c.dir)), []);
  });
});

/**
 * What: Runs every command that adds to the case log, each on a copy, while one
 *   capture cannot be added to; every one has to work and leave that capture
 *   as it is.
 * Why: One capture that is not copied yet must not stop the work on the case.
 * Security/quality: Exit code 0 alone would also fit a command that did
 *   nothing, so a change is asked for, too.
 */
async function othersWork(c: TestCase): Promise<void> {
  for (const [name, args] of Object.entries(WRITING)) {
    const other = await c.copy();
    const [all, own] = [contents(other.dir), contents(await captureObject(other))];
    const r = await said(args(other));
    assert.equal(r.code, 0, `${name}: ${r.text}`);
    assert.ok(changed(all, contents(other.dir)).length > 0, `${name}: something is written`);
    assert.deepEqual(changed(own, contents(await captureObject(other))), [], `${name}: the capture stays as it is`);
  }
}

describe('an empty version folder beyond the next one', () => {
  // What: makes the folder after the next one. Why: a sync may make folders
  // first and fill them later. Security/quality: must not be there yet.
  const emptyAhead = (object: string): string => {
    const folder = join(object, `v${newestOf(object) + 2}`);
    mkdirSync(folder);
    return folder;
  };

  it('stops everything that adds to the case log, as an event could be lost when the versions arrive', LIMIT, async () => {
    const c = await plain.copy();
    const object = await c.logObject();
    const folder = emptyAhead(object);
    await checkNames(c, object);
    for (const args of [...Object.values(WRITING).map((w) => w(c)), ['custody', firstOf(c), '--action', 'note', '--note', 'afterwards'], ['case', 'add', c.dir, captures[2] as string]]) await refusedAt(c, args, object);
    rmdirSync(folder);
    assert.equal((await said(['case', 'check', c.dir])).code, 0, 'nothing else was wrong');
  });

  it('stops only custody of the capture, if it lies there', LIMIT, async () => {
    const c = await plain.copy();
    const object = await captureObject(c);
    const folder = emptyAhead(object);
    await checkNames(c, object);
    await refusedAt(c, ['custody', firstOf(c), '--action', 'note', '--note', 'afterwards'], object);
    await othersWork(c);
    const other = await said(['custody', join(c.dir, basename(captures[1] as string)), '--action', 'note', '--note', 'afterwards']);
    assert.equal(other.code, 0, other.text);
    rmdirSync(folder);
    assert.equal((await said(['case', 'check', c.dir])).code, 0, 'nothing else was wrong');
  });
});

describe('a changed inventory at the top that names a version two before the newest', () => {
  for (const where of ['case log', 'capture'] as const) {
    it(`is damage, and gets no advice to wait or to copy again, although its hash file fits (${where})`, LIMIT, async () => {
      const c = await plain.copy();
      const object = where === 'case log' ? await c.logObject() : await captureObject(c);
      rootBack(object, 2);
      assert.deepEqual((await checkEvent(c.dir)).event['newerSteps'], [object], 'only behind, before it is changed');
      const [inventory, hash] = ROOT_INVENTORY.map((name) => join(object, name)) as [string, string];
      const read = JSON.parse(readFileSync(inventory, 'utf8')) as { versions: { v1: { created: string } } };
      read.versions.v1.created = '2001-02-03T04:05:06Z';
      const text = `${JSON.stringify(read, null, 2)}\n`;
      writeFileSync(inventory, text);
      writeFileSync(hash, sidecarText(await ocflDigest(text)));
      const before = contents(c.dir);
      const { code, event } = await checkEvent(c.dir);
      assert.deepEqual([code, Object.hasOwn(event, 'newerSteps')], [1, false], JSON.stringify(event));
      const custody = ['custody', firstOf(c), '--action', 'note', '--note', 'afterwards'];
      for (const lang of LANGS) {
        const check = await said(['case', 'check', c.dir], { lang });
        assert.equal(check.code, 1, check.text);
        const write = await said(where === 'case log' ? ['case', 'note', c.dir, '--note', 'afterwards'] : custody, { lang });
        assert.equal(write.code, 2, write.text);
        for (const { text: words } of [check, write]) assert.doesNotMatch(words, WAIT);
      }
      assert.deepEqual(changed(before, contents(c.dir)), [], 'nothing is written');
    });
  }
});

describe('a capture whose inventory at the top is two versions behind its chain of custody', () => {
  it('is named by the check, takes no further line, and is whole once it is brought up to date', LIMIT, async () => {
    const c = await plain.copy();
    const object = await captureObject(c);
    rootBack(object, 2);
    await checkNames(c, object);
    await refusedAt(c, ['custody', firstOf(c), '--action', 'note', '--note', 'afterwards'], object);
    // Whatever the other commands do, this object stays as it is.
    await othersWork(c);
    rootBack(object, 0);
    const check = await said(['case', 'check', c.dir]);
    assert.equal(check.code, 0, check.text);
    const line = await said(['custody', firstOf(c), '--action', 'note', '--note', 'afterwards']);
    assert.equal(line.code, 0, line.text);
    assert.equal((await said(['case', 'check', c.dir])).code, 0);
  });
});
