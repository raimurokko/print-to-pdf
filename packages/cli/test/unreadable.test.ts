/**
 * What: Tests a case of which a part cannot be read just now, because the
 *   right to read it is missing or the drive reports an error: in the case
 *   log and in a capture, with every step finished and with one cut short.
 *   The check and the commands that write name the place and send the user to
 *   the read permission and the drive, and the check says which capture it
 *   did not look at completely. The commands that add nothing to that capture
 *   go on. Also a folder of the storage that cannot be listed: the check ends
 *   there, but warns of key shares first.
 * Why: Nothing is lost in such a case. Words like "missing", "changed" or
 *   "restore from a backup" would make people replace a whole case with an
 *   older one.
 * Security/quality: The rights are taken away on copies only and always given
 *   back, also if a test fails; then the case must be whole and unchanged.
 *   Where rights do not lock (Windows, root) the error is put in by the test.
 *   No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { chmodSync, cpSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { OCFL_OBJECT_DECLARATION, ocflObjectPath } from '@print-to-pdf/core';
import { checkEvent, type Lang, LANGS, PASSED, said, times } from './support/checksaid.ts';
import { type Begun, cutBack } from './support/cutshort.ts';
import { plainText } from './support/exacttext.ts';
import { type Plan, watched } from './support/journalfs.ts';
import { saveCapture, share, type ShareSearch, textOf } from './support/keyshares.ts';
import { caseOps, changed, contents, failure, newPath, NO_LOCKING, ocfl, ocflCase, reasonOf, removeAll, TestCase } from './support/signing.ts';

const { addCustodyEvent, stampMissing } = await import('../src/custody.ts');

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 180_000 } as const;
const KINDS: readonly Begun[] = ['inventory and hash old', 'hash old'];
const PLACES = ['case log', 'capture'] as const;
type Place = (typeof PLACES)[number];

/** The message up to the path. */
const UNREAD: Readonly<Record<Lang, string>> = {
  de: 'Ein Teil der Akte ist nicht lesbar. Prüfen Sie die Leserechte und das Laufwerk, und starten Sie den Befehl noch einmal: ',
  en: 'Part of the case cannot be read. Check the read permission and the drive, then run the command again: ',
};
/** What must not be said: that the log is gone, that a step is damaged, that a backup helps, or that a capture is missing or to be added again. */
const NEVER = /fehlt oder ist leer|missing or empty|nur teilweise gespeichert|only partly saved|aus einer Sicherung|from a backup|fehlt \(ohne Austragen\)|missing \(no removal recorded\)|case add/u;

/** Said below it of a capture that was not compared with the log, word for word. */
const PARTLY: Readonly<Record<Lang, (capture: string) => string>> = {
  de: (capture) => `        ${capture}: Dieser Beleg wurde nicht vollständig geprüft.`,
  en: (capture) => `        ${capture}: This capture was not checked completely.`,
};
/** Any form of these words. */
const PARTLY_ANY = /nicht vollständig geprüft|not checked completely/u;
/** What else the check may say below the first line if the log itself cannot be read. */
const REST: Readonly<Record<Lang, string>> = { de: '        Der Rest der Akte wurde nicht geprüft.', en: '        The rest of the case was not checked.' };
/** The hint that a file was not searched for key shares; it is no finding, and true of a file that cannot be read. */
const UNSEARCHED = /^(?:HINWEIS Nicht nach Teilschlüsseln durchsucht \(nicht lesbar\)|NOTE {4}Not searched for key shares \(cannot be read\)): /u;
/** What would only repeat, or wrongly explain, that something cannot be read. */
const REPEATED = /bad object declaration|outside any object|(?:log|Protokoll): unreadable|: cannot be read(?:\n|$)/u;

let captures: string[] = [];
/** A whole case with two captures; the last step is a note in the log, or a line in the chain of the first capture. */
const bases = new Map<Place, TestCase>();
/** Identifiers of the two objects. */
const ids = new Map<Place, string>();

before(async () => {
  captures = await Promise.all([1, 2, 3].map((n) => saveCapture(newPath('captures'), n)));
  const start = await TestCase.make('ocfl');
  for (const capture of captures.slice(0, 2)) await ocflCase.importCapture(start.dir, capture, { copied: true });
  const { store, members } = await ocflCase.readOcflCase(start.dir);
  ids.set('case log', `urn:uuid:${store.info.logObject}`).set('capture', `urn:uuid:${members[0]?.captureId as string}`);
  const log = await start.copy();
  await log.note();
  bases.set('case log', log);
  await addCustodyEvent(join(start.dir, basename(captures[0] as string)), { action: 'note', note: 'looked at' });
  bases.set('capture', start);
}, LIMIT);
after(removeAll);

/** A copy of a case, and the object of its last step. */
interface Copy {
  readonly c: TestCase;
  readonly place: Place;
  readonly object: string;
  /** The newest version of the object. */
  readonly head: string;
}

/**
 * What: Copies the case for a place, with its last step cut short if asked.
 * Why: Each test takes rights away or damages something.
 * Security/quality: The copy lies in the private folder of this file.
 */
async function copyOf(place: Place, begun?: Begun): Promise<Copy> {
  const c = await (bases.get(place) as TestCase).copy();
  const object = join(c.dir, ocfl.OCFL_FOLDER, ...(await ocflObjectPath(ids.get(place) as string)).split('/'));
  if (begun !== undefined) await cutBack(object, begun);
  return { c, place, object, head: `v${readdirSync(object).filter((n) => /^v\d+$/u.test(n)).length}` };
}

/**
 * What: The file with the line the newest version holds.
 * Why: It is what the last step saved, so every command reads it.
 * Security/quality: Fails if the version holds anything else, so no wrong file
 *   is locked.
 */
function newestLine({ object, head }: Copy): string {
  const files = readdirSync(join(object, head, 'content'), { recursive: true, withFileTypes: true }).filter((e) => e.isFile());
  assert.equal(files.length, 1, 'the step saved one line');
  return join((files[0] as { parentPath: string }).parentPath, (files[0] as { name: string }).name);
}

/** Every kind of place in an object that a command has to read. */
const PARTS: Readonly<Record<string, (copy: Copy) => string>> = {
  'the newest line': newestLine,
  'the inventory at the top': ({ object }) => join(object, 'inventory.json'),
  'its hash file': ({ object }) => join(object, 'inventory.json.sha256'),
  'the inventory of the newest version': ({ object, head }) => join(object, head, 'inventory.json'),
  'the declaration of the object': ({ object }) => join(object, OCFL_OBJECT_DECLARATION.name),
  'the folder of the object': ({ object }) => object,
};

/**
 * What: Takes the rights to a file or folder away, all or down to "left", does
 *   the work, and gives them back.
 * Why: What is tested is only true while the place cannot be read; the
 *   comparison afterwards has to read it.
 * Security/quality: The rights come back whatever the work does, so nothing
 *   is left that could not be deleted.
 */
async function whileLocked<T>(path: string, work: () => Promise<T>, left = 0): Promise<T> {
  const { mode } = statSync(path);
  chmodSync(path, left);
  try {
    return await work();
  } finally {
    chmodSync(path, mode & 0o777);
  }
}

/**
 * What: Shows that a text says once what cannot be read, with the path, and
 *   claims no loss.
 * Why: The way out is to look at the rights or the drive, and nothing else.
 * Security/quality: The sentence is compared to the letter. Of a folder, a file
 *   in it may be named.
 */
function saysUnread(text: string, lang: Lang, path: string): void {
  assert.equal(times(text, UNREAD[lang]), 1, `said once: ${text}`);
  const place = plainText(text).split(plainText(UNREAD[lang]))[1] as string;
  assert.ok(place.startsWith(plainText(path)), `the path ${path} follows: ${text}`);
  assert.doesNotMatch(text, NEVER);
}

/** What a check that meets an unreadable place has to say apart from the place. */
interface Beside {
  /** The folder of the capture that was not checked completely, if one was taken in and is still in the case. */
  readonly partly?: string;
  /** Whether a step was cut short, which has lines of its own. */
  readonly begun: boolean;
}
/**
 * What: What the check has to say beside the place for a copy as "copyOf"
 *   makes it.
 * Why: Only a capture is named; of the log, the rest of the case is not checked.
 * Security/quality: Pure.
 */
const beside = (place: Place, begun?: Begun): Beside => ({ ...(place === 'capture' ? { partly: basename(captures[0] as string) } : {}), begun: begun !== undefined });

/**
 * What: Shows that the check fails, names the place in both languages and as
 *   JSON, calls nothing lost, and names the capture it did not check
 *   completely, or none. Without a step that was cut short, nothing else may
 *   be found.
 * Why: A program must be able to tell a missing right from damage, too. A
 *   second line on the same place reads like a second fault, and a capture
 *   that was passed over in silence like a sound one.
 * Security/quality: Every field for a loss is asked for by name. The lines are
 *   compared as a whole, so an unknown one fails. With a step cut short, only
 *   the lines that are wrong are ruled out, as the step has findings too.
 */
async function checkNames(c: TestCase, path: string, { partly, begun }: Beside): Promise<void> {
  const { code, event } = await checkEvent(c.dir);
  assert.deepEqual([code, event['ok'], event['missing']], [1, false, []], JSON.stringify(event));
  const unread = event['unreadable'] as readonly string[] | undefined;
  assert.equal(unread?.length, 1, JSON.stringify(event));
  // Of a folder, a file in it may be named that could not be reached.
  assert.ok((unread[0] as string).startsWith(path), `${path}: ${unread[0]}`);
  for (const field of ['logMissing', 'damagedStep', 'filesLost', 'newerSteps']) assert.equal(Object.hasOwn(event, field), false, `${field}: ${JSON.stringify(event)}`);
  assert.deepEqual(event['partlyChecked'], partly === undefined ? undefined : [partly], JSON.stringify(event));
  for (const problem of (event['storage'] as { problems?: readonly string[] } | undefined)?.problems ?? []) assert.doesNotMatch(problem, /\b(?:missing|changed)\b/u);
  for (const lang of LANGS) {
    const r = await said(['case', 'check', c.dir], { lang });
    assert.equal(r.code, 1, r.text);
    saysUnread(r.text, lang, path);
    assert.doesNotMatch(r.text, PASSED);
    const lines = r.err.split('\n');
    const at = lines.findIndex((l) => l.includes(UNREAD[lang]));
    if (partly !== undefined) assert.equal(lines[at + 1], PARTLY[lang](partly), `right after the place: ${r.text}`);
    assert.equal(lines.filter((l) => PARTLY_ANY.test(l)).length, partly === undefined ? 0 : 1, r.text);
    assert.doesNotMatch(r.text, REPEATED);
    if (begun) continue;
    // After the first line, which only says that the case failed.
    const others = lines.filter((l, i) => i > 0 && i !== at && !PARTLY_ANY.test(l) && l !== REST[lang] && !UNSEARCHED.test(l));
    assert.deepEqual([at, others], [1, []], `nothing else is found: ${r.text}`);
  }
}

/**
 * What: The path of the first capture in a case.
 * Why: Commands take a capture by its path.
 * Security/quality: Pure.
 */
const firstOf = (dir: string): string => join(dir, basename(captures[0] as string));
/** The commands that add to the object of a place. */
const WRITING: Readonly<Record<Place, Readonly<Record<string, (dir: string) => readonly string[]>>>> = {
  'case log': {
    'case note': (d) => ['case', 'note', d, '--note', 'afterwards'],
    'case add': (d) => ['case', 'add', d, captures[2] as string],
    'case remove': (d) => ['case', 'remove', d, basename(captures[1] as string)],
    'case hand-over': (d) => ['case', 'hand-over', d, '--to', 'Court'],
    'case sign': (d) => ['case', 'sign', d, '--signing-passphrase', 'env:SP'],
    custody: (d) => ['custody', firstOf(d), '--action', 'note', '--note', 'afterwards'],
  },
  capture: { custody: (d) => ['custody', firstOf(d), '--action', 'note', '--note', 'afterwards'] },
};

/** The commands that add nothing to the first capture, in the order they are run on one case. */
const OTHERS: Readonly<Record<string, (dir: string) => readonly string[]>> = {
  ...Object.fromEntries(Object.entries(WRITING['case log']).filter(([name]) => name !== 'custody' && name !== 'case remove')),
  'custody of another capture': (d) => ['custody', join(d, basename(captures[1] as string)), '--action', 'note', '--note', 'afterwards'],
  // Last, as the capture is gone from the case afterwards.
  'case remove': WRITING['case log']['case remove'] as (dir: string) => readonly string[],
};

/**
 * What: Shows that every command that adds to the place is refused with the
 *   message.
 * Why: What cannot be read cannot be built on.
 * Security/quality: The whole case is compared after each command, once it can
 *   be read again.
 */
async function allRefused(copy: Copy, path: string): Promise<void> {
  const before = contents(copy.c.dir);
  for (const [i, [name, args]] of Object.entries(WRITING[copy.place]).entries()) {
    for (const lang of copy.place === 'capture' ? LANGS : [LANGS[i % LANGS.length] as Lang]) {
      const r = await whileLocked(path, () => said(args(copy.c.dir), { lang }));
      assert.equal(r.code, 2, `${name}: ${r.text}`);
      saysUnread(r.text, lang, path);
      assert.deepEqual(changed(before, contents(copy.c.dir)), [], `${name}: nothing is written`);
    }
  }
}

/**
 * What: Shows that the next command that writes works, and that the case is
 *   whole.
 * Why: A missing right must leave nothing behind once it is back.
 * Security/quality: Asked with the commands of a user.
 */
async function goesOn({ c, place }: Copy): Promise<void> {
  const r = await said((WRITING[place]['case note'] ?? WRITING[place]['custody'] as (dir: string) => readonly string[])(c.dir));
  assert.equal(r.code, 0, r.text);
  const check = await said(['case', 'check', c.dir]);
  assert.equal(check.code, 0, check.text);
}

describe('a part of the storage that cannot be read just now', { skip: NO_LOCKING }, () => {
  for (const place of PLACES) for (const [what, part] of Object.entries(PARTS)) {
    it(`is named, and nothing is written or called lost (${place}): ${what}`, LIMIT, async () => {
      const copy = await copyOf(place);
      const path = part(copy);
      const before = contents(copy.c.dir);
      await whileLocked(path, () => checkNames(copy.c, path, beside(place)));
      await allRefused(copy, path);
      assert.deepEqual(changed(before, contents(copy.c.dir)), []);
      const check = await said(['case', 'check', copy.c.dir]);
      assert.equal(check.code, 0, `whole once it can be read: ${check.text}`);
      await goesOn(copy);
    });
  }

  for (const place of PLACES) for (const begun of KINDS) for (const [what, part] of Object.entries(PARTS)) {
    it(`does not make a whole step that was cut short a damaged one (${place}, ${begun}): ${what}`, LIMIT, async () => {
      const copy = await copyOf(place, begun);
      const path = part(copy);
      const line = newestLine(copy);
      const before = contents(copy.c.dir);
      await whileLocked(path, () => checkNames(copy.c, path, beside(place, begun)));
      await allRefused(copy, path);
      assert.deepEqual(changed(before, contents(copy.c.dir)), [], what);
      // Read again, the step is only begun, and the next command finishes it.
      const { event } = await checkEvent(copy.c.dir);
      assert.deepEqual([event['begunStep'], Object.hasOwn(event, 'unreadable')], [true, false], JSON.stringify(event));
      await goesOn(copy);
      const name = line.slice(copy.c.dir.length + 1).replaceAll('\\', '/');
      assert.ok(before[name] !== undefined && contents(copy.c.dir)[name] === before[name], `${what}: the line of the step is kept`);
    });
  }

  for (const place of PLACES) for (const begun of KINDS) {
    it(`is no damaged step either if only the names in the folder of the object cannot be read (${place}, ${begun})`, LIMIT, async () => {
      const copy = await copyOf(place, begun);
      const { c, object } = copy;
      const before = contents(c.dir);
      // Its files can still be opened, and new ones made: only looking is not allowed.
      const LEFT = 0o300;
      for (const lang of LANGS) {
        // The check may also end here, as for any folder it cannot list.
        const check = await whileLocked(object, () => said(['case', 'check', c.dir], { lang }), LEFT);
        assert.notEqual(check.code, 0, check.text);
        assert.ok(plainText(check.text).includes(plainText(object)), check.text);
        for (const wrong of [NEVER, PASSED, REPEATED]) assert.doesNotMatch(check.text, wrong);
        const r = await whileLocked(object, () => said((WRITING[place]['case note'] ?? WRITING[place]['custody'] as (dir: string) => readonly string[])(c.dir), { lang }), LEFT);
        assert.equal(r.code, 2, r.text);
        saysUnread(r.text, lang, object);
        assert.deepEqual(changed(before, contents(c.dir)), [], 'nothing is written');
      }
      await goesOn(copy);
    });
  }

  for (const what of ['the newest line', 'the inventory at the top'] as const) {
    it(`gives no advice to add a capture that is only stored, as the log might name it: ${what} of the log`, LIMIT, async () => {
      const copy = await copyOf('case log');
      const { c, object } = copy;
      const { captureId } = await ocflCase.importCapture(c.dir, captures[2] as string, { copied: true }) as { captureId?: string };
      const id = captureId ?? (await c.state()).members.at(-1)?.captureId as string;
      // The log as it was before, and the capture as a stopped run leaves it.
      rmSync(object, { recursive: true });
      cpSync(await (bases.get('case log') as TestCase).logObject(), object, { recursive: true });
      await cutBack(join(c.dir, ocfl.OCFL_FOLDER, ...(await ocflObjectPath(`urn:uuid:${id}`)).split('/')), 'inventory and hash old');
      const { event } = await checkEvent(c.dir);
      assert.deepEqual((event['begunIn'] as readonly { part: string; captureId?: string }[]).map((b) => [b.part, b.captureId]), [['capture', id]], 'only stored');
      for (const lang of LANGS) assert.match((await said(['case', 'check', c.dir], { lang })).text, /case add/u, 'the advice, while the log can be read');

      const path = (PARTS[what] as (copy: Copy) => string)(copy);
      await whileLocked(path, async () => {
        assert.equal(Object.hasOwn((await checkEvent(c.dir)).event, 'begunIn'), false);
        await checkNames(c, path, beside('case log', 'inventory and hash old'));
      });
    });
  }

  it('stops nothing but custody of this capture, if a line of the chain of a whole capture is locked', LIMIT, async () => {
    const copy = await copyOf('capture');
    const { c, object } = copy;
    const line = newestLine(copy);
    const before = contents(object);
    await whileLocked(line, () => checkNames(c, line, beside('capture')));
    await allRefused(copy, line);
    for (const [name, args] of Object.entries(OTHERS)) {
      const events = (await c.state()).events.length;
      const r = await whileLocked(line, () => said(args(c.dir)));
      assert.equal(r.code, 0, `${name}: ${r.text}`);
      assert.deepEqual(changed(before, contents(object)), [], `${name}: the capture stays as it is`);
      assert.equal((await c.state()).events.length, events + (name === 'case sign' ? 0 : 1), name);
    }
    await whileLocked(line, () => checkNames(c, line, beside('capture')));
    assert.equal((await said(['case', 'check', c.dir])).code, 0);
  });

  it('is named by the check for a file of a capture, too', LIMIT, async () => {
    const copy = await copyOf('capture');
    const files = readdirSync(join(copy.object, 'v1', 'content'), { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && !basename(e.parentPath).startsWith('custody'));
    assert.ok(files.length >= 3);
    for (const { parentPath, name } of files) {
      const path = join(parentPath, name);
      await whileLocked(path, () => checkNames(copy.c, path, beside('capture')));
    }
    assert.equal((await said(['case', 'check', copy.c.dir])).code, 0);
  });

  it('is named with every place, if there are several', LIMIT, async () => {
    const { c, object } = await copyOf('capture');
    const paths = [join(await c.logObject(), 'v1', 'content', 'log', '1.jsonl'), join(object, 'v1', 'content', 'custody', '1.json')];
    const { event, texts } = await whileLocked(paths[0] as string, () => whileLocked(paths[1] as string, async () => ({
      event: (await checkEvent(c.dir)).event,
      texts: await Promise.all(LANGS.map(async (lang) => (await said(['case', 'check', c.dir], { lang })).text)),
    })));
    assert.deepEqual([...(event['unreadable'] as readonly string[])].sort(), [...paths].sort());
    // Without the log nobody knows the captures, so the rest of the case is said to be unchecked.
    assert.equal(Object.hasOwn(event, 'partlyChecked'), false, JSON.stringify(event));
    for (const text of texts) for (const path of paths) assert.ok(plainText(text).includes(plainText(path)), text);
  });

  it('stops saving a page into the case before the page is loaded', LIMIT, async () => {
    const copy = await copyOf('case log');
    const path = newestLine(copy);
    const error = await whileLocked(path, () => failure(caseOps.guardAnyCase(copy.c.dir, { env: copy.c.env }), 'guard'));
    assert.deepEqual([reasonOf(error), error.message], ['unreadable', path]);
  });
});

describe('a drive that reports an error while a part of the storage is read', () => {
  /**
   * What: A plan that lets every opening and reading of one file fail.
   * Why: Rights do not lock on every system, and a drive has errors of its
   *   own.
   * Security/quality: Changes nothing in the case; every other step is the
   *   real one.
   */
  const failing = (c: TestCase, path: string, code: string): Plan => {
    const inside = path.slice(c.dir.length + 1).replaceAll('\\', '/');
    return { fault: (s) => (s.path === inside && ['open', 'read', 'readFile'].includes(s.op) ? { at: 'before', code } : undefined) };
  };
  for (const place of PLACES) for (const code of ['EIO', 'EPERM', 'EACCES'] as const) for (const what of ['the newest line', 'the inventory at the top', 'the declaration of the object'] as const) {
    it(`is no loss either (${place}, ${code}): ${what}`, LIMIT, async () => {
      for (const begun of [undefined, 'inventory and hash old'] as const) {
        const copy = await copyOf(place, begun);
        const path = (PARTS[what] as (copy: Copy) => string)(copy);
        const before = contents(copy.c.dir);
        const plan = failing(copy.c, path, code);
        const check = await watched(copy.c.dir, plan, () => checkEvent(copy.c.dir));
        assert.deepEqual([check.value?.code, check.value?.event['unreadable'], Object.hasOwn(check.value?.event ?? {}, 'damagedStep'), Object.hasOwn(check.value?.event ?? {}, 'logMissing')], [1, [path], false, false], `${what}: ${JSON.stringify(check.value?.event ?? String(check.error))}`);
        const write = await watched(copy.c.dir, plan, () => said(WRITING[place]['custody']?.(copy.c.dir) as readonly string[]));
        assert.equal(write.value?.code, 2, write.value?.text);
        saysUnread(write.value?.text as string, 'en', path);
        assert.deepEqual(changed(before, contents(copy.c.dir)), [], what);
        await goesOn(copy);
      }
    });
  }
});

describe('a step at one capture that cannot be finished', () => {
  /**
   * What: Makes the case with a step at the first capture cut short, the
   *   capture being in the case or taken out.
   * Why: A capture that was taken out keeps its object, and with it the step.
   * Security/quality: It is taken out before the step is cut short, or that
   *   command would finish it.
   */
  const caseWith = async (state: 'in the case' | 'taken out'): Promise<Copy> => {
    const copy = await copyOf('capture');
    if (state === 'taken out') await ocflCase.ocflRemoveOrNote(copy.c.dir, 'removed', { which: basename(captures[0] as string) });
    await cutBack(copy.object, 'inventory and hash old');
    return copy;
  };
  /** The words for a damaged step, up to the way out. */
  const DAMAGED: Readonly<Record<Lang, string>> = { de: 'Er lässt sich nicht fertigstellen.', en: 'It cannot be completed.' };

  for (const state of ['in the case', 'taken out'] as const) for (const [what, skip] of [['damaged', false], ['unreadable', NO_LOCKING]] as const) {
    it(`stops only what adds to this capture (${what}, ${state})`, { ...LIMIT, skip }, async () => {
      const copy = await caseWith(state);
      const { c, object } = copy;
      const line = newestLine(copy);
      if (what === 'damaged') writeFileSync(line, '{}\n');
      const before = contents(object);
      // What: does the work while the damage lasts. Why: an unread file is only
      // unread for that time. Security/quality: the rights always come back.
      const during = <T>(work: () => Promise<T>): Promise<T> => (what === 'damaged' ? work() : whileLocked(line, work));
      // What: wants the state named by the check. Why: the other commands must
      // not hide it. Security/quality: asked before and after them.
      const checked = (): Promise<void> => during(async () => {
        if (what === 'unreadable') return checkNames(c, line, state === 'in the case' ? beside('capture', 'inventory and hash old') : { begun: true });
        const { code, event } = await checkEvent(c.dir);
        assert.deepEqual([code, event['damagedStep'], Object.hasOwn(event, 'unreadable')], [1, [`${line}: changed`], false], JSON.stringify(event));
        for (const lang of LANGS) assert.equal(times((await said(['case', 'check', c.dir], { lang })).text, DAMAGED[lang]), 1);
      });
      await checked();
      // First what must be refused, on the case as it is.
      const whole = contents(c.dir);
      for (const lang of LANGS) {
        const r = await during(() => said(['custody', firstOf(c.dir), '--action', 'note', '--note', 'afterwards'], { lang }));
        assert.equal(r.code, 2, r.text);
        // Of a capture that was taken out, a chain is not looked for.
        if (state === 'in the case') {
          if (what === 'damaged') assert.equal(times(r.text, DAMAGED[lang]), 1, r.text);
          else saysUnread(r.text, lang, line);
        }
      }
      let asked = 0;
      const late = await during(() => failure(stampMissing(firstOf(c.dir), async () => {
        asked += 1;
        return { response: Uint8Array.of(0x30), genTime: new Date() } as never;
      }), 'late time-stamps'));
      if (state === 'in the case') assert.equal(reasonOf(late), what === 'damaged' ? 'step-damaged' : 'unreadable');
      assert.equal(asked, 0, 'no authority is asked for a stamp that cannot be kept');
      assert.deepEqual(changed(whole, contents(c.dir)), [], 'nothing is written');

      for (const [name, args] of Object.entries(OTHERS)) {
        const events = (await c.state()).events.length;
        const r = await during(() => said(args(c.dir)));
        assert.equal(r.code, 0, `${name}: ${r.text}`);
        assert.deepEqual(changed(before, contents(object)), [], `${name}: the capture stays as it is`);
        assert.equal((await c.state()).events.length, events + (name === 'case sign' ? 0 : 1), name);
      }
      await checked();
      if (what === 'damaged') return;
      // Read again, the step is finished by the next command.
      const note = await said(['case', 'note', c.dir, '--note', 'afterwards']);
      assert.equal(note.code, 0, note.text);
      const check = await said(['case', 'check', c.dir]);
      assert.equal(check.code, 0, check.text);
    });
  }
});

describe('a folder of the storage that cannot be listed', { skip: NO_LOCKING }, () => {
  const FILE = 'part-a.json';
  const CANNOT_READ: Readonly<Record<Lang, string>> = { de: 'kann nicht gelesen werden', en: 'Cannot read the file' };
  const COUNT: Readonly<Record<Lang, string>> = { de: 'vorhanden: 1, nötig: 2.', en: 'found: 1, needed: 2.' };
  const FOLDERS: Readonly<Record<string, (copy: Copy) => string>> = {
    'the whole storage': ({ c }) => join(c.dir, ocfl.OCFL_FOLDER),
    'a folder on the way to a capture': ({ object }) => dirname(object),
    'the first version of a capture': ({ object }) => join(object, 'v1'),
    'the content of that version': ({ object }) => join(object, 'v1', 'content'),
  };
  /**
   * What: The one JSON event of a check that came to no result.
   * Why: Programs read this instead of the text.
   * Security/quality: Fails if there is any other event, so no result is
   *   claimed beside it.
   */
  const errorOf = async (c: TestCase): Promise<Readonly<Record<string, unknown>>> => {
    const r = await said(['case', 'check', c.dir], { json: true });
    const events = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as Record<string, unknown>);
    assert.deepEqual([r.code, events.map((e) => e['event'])], [2, ['error']], r.text);
    return events[0] as Record<string, unknown>;
  };

  for (const [what, folder] of Object.entries(FOLDERS)) {
    it(`ends the check, but key shares in the case are named before: ${what}`, LIMIT, async () => {
      const copy = await copyOf('capture');
      const { c } = copy;
      const without = await whileLocked(folder(copy), () => errorOf(c));
      // That the folder could not be searched may be said, but no share is claimed.
      const none = without['keyShares'] as ShareSearch | undefined;
      assert.deepEqual([none?.groups ?? [], none?.lookalikes ?? []], [[], []], JSON.stringify(without));
      writeFileSync(c.path(FILE), textOf(share({ k: 2 })), { flag: 'wx' });
      const before = contents(c.dir);
      await whileLocked(folder(copy), async () => {
        const event = await errorOf(c);
        assert.deepEqual((event['keyShares'] as ShareSearch | undefined)?.groups.map((g) => [g.parts, g.needed, g.files]), [[1, 2, [FILE]]], JSON.stringify(event));
        for (const lang of LANGS) {
          const r = await said(['case', 'check', c.dir], { lang });
          assert.equal(r.code, 2, r.text);
          const [warned, ended] = [r.err.indexOf(FILE), r.err.indexOf(CANNOT_READ[lang])];
          assert.ok(warned >= 0 && ended > warned, `the warning, then why the check ends: ${r.err}`);
          assert.equal(times(r.err, COUNT[lang]), 1, r.err);
          assert.equal(times(r.err, CANNOT_READ[lang]), 1, r.err);
          assert.doesNotMatch(r.text, PASSED);
        }
      });
      assert.deepEqual(changed(before, contents(c.dir)), [], 'the check only reads');
    });
  }
});
