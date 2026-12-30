/**
 * What: Tests three things that are said when storing fails or leaves
 *   something behind: that the case log "may not have been updated" after
 *   "custody", and why if the log could not be read or is behind its newest
 *   version folder; which working folders are left ("leftFolders" in the JSON
 *   output), and that a failed "case migrate" took everything back, whichever
 *   version it failed at.
 * Why: "Was not updated" would be wrong if the line may be there. Programs
 *   must learn of folders with copies of captures as well. And after a failed
 *   move nothing may sound as if something were saved, as the user then
 *   leaves the move alone.
 * Security/quality: Each fault is placed by the steps of the very run and must
 *   have been met. The move is tried at every version it writes. Each run
 *   works on a copy or a target of its own. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, readdirSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { checkEvent, type Lang, LANGS, PASSED, said, type Said, times } from './support/checksaid.ts';
import { saysExactly } from './support/exacttext.ts';
import { type Fault, type Plan, skipForcing, type Step, watched } from './support/journalfs.ts';
import { saveCapture } from './support/keyshares.ts';
import { cases, changed, contents, newPath, ocflCase, removeAll, ROOT_INVENTORY, TestCase } from './support/signing.ts';

const { addCustodyEvent } = await import('../src/custody.ts');
const { recordAnyChainHead } = await import('../src/caseops.ts');

/** Longest time for one test; the longest goes through every version of a move. */
const LIMIT = { timeout: 300_000 } as const;

let captures: string[] = [];
let base: TestCase;
/** A case in the older layout, with several lines in its log and in a chain of custody. */
let older: TestCase;
before(async () => {
  skipForcing(dirname(newPath('x')));
  captures = await Promise.all([1, 2].map((n) => saveCapture(newPath('captures'), n)));
  base = await TestCase.make('ocfl');
  await ocflCase.importCapture(base.dir, captures[0] as string, { copied: true });
  older = await TestCase.make('folder', { lines: 2 });
  for (const capture of captures) await cases.addToCase(older.dir, capture);
  await addCustodyEvent(join(older.dir, basename(captures[0] as string)), { action: 'note', note: 'a second line' }, new Date(), undefined, recordAnyChainHead);
}, LIMIT);
after(() => {
  skipForcing(undefined);
  removeAll();
});

/** The folder of the capture in a case (test helper). */
const captureIn = (c: TestCase): string => join(c.dir, basename(captures[0] as string));
/** The events of a run with JSON output (test helper). */
const eventsOf = (r: Said): Record<string, unknown>[] => r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as Record<string, unknown>);

/** The rename that moves a version into its object, and the object it goes to (test helper). */
const VERSION = /^(?:.+\/)?(ocfl\/.+)\/v\d+$/u;
const objectOf = (s: Step): string | undefined => (s.op === 'rename' ? VERSION.exec(s.to ?? '')?.[1] : undefined);

/**
 * What: Runs a command whose watched folder has a fault, and gives what was
 *   said; fails if the command let the error through.
 * Why: Every test here looks at the words of a command that met a fault.
 * Security/quality: The fault only reaches steps inside the watched folder.
 */
async function saidWith(dir: string, plan: Plan, args: readonly string[], how: Parameters<typeof said>[1]): Promise<Said> {
  const { value, error } = await watched(dir, plan, () => said(args, how));
  if (value === undefined) throw new Error('the command must catch the error itself', { cause: error });
  return value;
}

describe('"custody" when the line is stored, but updating the case log fails', () => {
  /** Everything but the reason, word for word. */
  const FAILED = {
    de: (maybe: boolean) => [`Achtung: Das Ereignis steht in der Verwahrkette, aber das Akten-Protokoll wurde ${maybe ? 'vielleicht ' : ''}nicht ergänzt (`, '). Wiederholen Sie den Befehl nicht. Prüfen Sie die Akte mit case check.'],
    en: (maybe: boolean) => [`Warning: the event is in the chain of custody, but the case log ${maybe ? 'may not have been' : 'was not'} updated (`, '). Do not run the command again. Check the case with case check.'],
  } as const;

  /** Lets the rename of the log's version, or of its inventory, fail before it is done (test helper). */
  async function logFault(c: TestCase, moved: boolean): Promise<{ plan: Plan; hit: () => number }> {
    const log = (await c.logObject()).slice(c.dir.length + 1).replaceAll('\\', '/');
    let hit = 0;
    const fault = (s: Step): Fault | undefined => {
      const at = s.op === 'rename' && (moved ? s.to === `${log}/inventory.json` : objectOf(s) === log);
      if (!at) return undefined;
      hit += 1;
      return { at: 'before', code: 'EIO' };
    };
    return { plan: { fault }, hit: () => hit };
  }

  for (const moved of [true, false]) {
    it(`says that the log ${moved ? 'may not have been' : 'was not'} updated if its version is ${moved ? 'there' : 'not there'}`, LIMIT, async () => {
      for (const lang of LANGS) {
        const c = await base.copy();
        const { plan, hit } = await logFault(c, moved);
        const r = await saidWith(c.dir, plan, ['custody', captureIn(c), '--action', 'note', '--note', 'once'], { lang });
        assert.ok(hit() > 0, 'the fault was met');
        assert.equal(r.code, 0, `the line is stored: ${r.text}`);
        const [start, end] = FAILED[lang](moved) as [string, string];
        const lines = r.text.split('\n').filter((l) => l.includes(start));
        assert.equal(lines.length, 1, r.text);
        const line = lines[0] as string;
        assert.ok(line.startsWith(start) && line.endsWith(end) && line.length > start.length + end.length, `the reason stands between: ${line}`);
        assert.doesNotMatch(line, /nicht lesbar|cannot be read|neuere Schritte|newer steps/u, 'neither of the two reasons that name a path');
        assert.equal(times(r.text, FAILED[lang](!moved)[0] as string), 0, r.text);
        const { store, members } = await ocflCase.readOcflCase(c.dir);
        const chain = await store.chain(members[0]?.captureId as string);
        assert.equal(chain.filter((l) => (JSON.parse(l) as { note?: string }).note === 'once').length, 1, 'the line is there once');
      }
    });

    it(`${moved ? 'gives' : 'does not give'} "caseMaybeSaved" to programs if its version is ${moved ? 'there' : 'not there'}`, LIMIT, async () => {
      const c = await base.copy();
      const { plan, hit } = await logFault(c, moved);
      const { value, error } = await watched(c.dir, plan, () => addCustodyEvent(captureIn(c), { action: 'note', note: 'once' }, new Date(), undefined, recordAnyChainHead));
      assert.equal(error, undefined);
      assert.ok(hit() > 0 && value !== undefined, 'the fault was met');
      assert.deepEqual([typeof value.caseFailed, value.caseMaybeSaved, value.caseEvent], ['string', moved ? true : undefined, undefined]);
    });
  }
});

describe('"custody" when the line is stored, but the case log can no longer be read or is behind', () => {
  /** Everything said about it, word for word. */
  const WHOLE: Readonly<Record<Lang, (why: string) => string>> = {
    de: (why) => `Achtung: Das Ereignis steht in der Verwahrkette, aber das Akten-Protokoll wurde nicht ergänzt (${why}). Wiederholen Sie den Befehl nicht. Prüfen Sie die Akte mit case check.`,
    en: (why) => `Warning: the event is in the chain of custody, but the case log was not updated (${why}). Do not run the command again. Check the case with case check.`,
  };
  const UNREAD: Readonly<Record<Lang, string>> = { de: 'nicht lesbar: ', en: 'cannot be read: ' };
  const NEWER: Readonly<Record<Lang, string>> = { de: 'neuere Schritte vorhanden: ', en: 'newer steps are there: ' };
  /** Advice that belongs to the same reasons elsewhere; followed here, it would double the line. */
  const REPEAT = /noch einmal|run the command again: |Wait until|copy the case again|Warten Sie/u;

  /**
   * What: Tells whether a step puts the last file of a new version of the
   *   capture in its place.
   * Why: From then on the line is stored, and only the case log is missing.
   * Security/quality: The log's own files do not count.
   */
  const lineStored = (s: Step, log: string): boolean => s.op === 'rename' && /^ocfl\/.+\/inventory\.json\.sha256$/u.test(s.to ?? '') && !(s.to as string).startsWith(`${log}/`);

  /**
   * What: Runs "custody" with something that befalls the log once the line is
   *   stored, and compares the whole message.
   * Why: Before that moment the command would be refused and nothing saved.
   * Security/quality: Fails if the moment never came. The line must be there
   *   once afterwards.
   */
  async function saysWhy(lang: Lang, c: TestCase, log: string, why: string, then: { readonly fault?: (s: Step) => Fault | undefined; readonly befall?: () => void }): Promise<void> {
    let stored = false;
    const r = await saidWith(c.dir, {
      fault: (s) => (stored ? then.fault?.(s) : undefined),
      after: (s) => {
        if (stored || !lineStored(s, log)) return;
        stored = true;
        then.befall?.();
      },
    }, ['custody', captureIn(c), '--action', 'note', '--note', 'once'], { lang });
    assert.ok(stored, `the line was stored: ${r.text}`);
    assert.equal(r.code, 0, r.text);
    saysExactly(r.text, '', WHOLE[lang](why));
    assert.doesNotMatch(r.text, REPEAT);
    const { event } = await checkEvent(c.dir);
    assert.equal(event['begunStep'], undefined, 'the line is finished');
    const chain = await saidLines(c, lang);
    assert.equal(times(chain, 'once'), 1, chain);
  }

  /**
   * What: The list of the chain of custody as the command shows it.
   * Why: It can be read while the log is behind.
   * Security/quality: Fails if the command does.
   */
  async function saidLines(c: TestCase, lang: Lang): Promise<string> {
    const r = await said(['custody', captureIn(c), '--list'], { lang });
    assert.equal(r.code, 0, r.text);
    return r.text;
  }

  it('says that the log cannot be read, with the path', LIMIT, async () => {
    for (const lang of LANGS) for (const code of ['EIO', 'EACCES']) {
      const c = await base.copy();
      const object = await c.logObject();
      const log = object.slice(c.dir.length + 1).replaceAll('\\', '/');
      await saysWhy(lang, c, log, `${UNREAD[lang]}${join(object, 'inventory.json')}`, {
        fault: (s) => (s.path === `${log}/inventory.json` && ['open', 'read', 'readFile'].includes(s.op) ? { at: 'before', code } : undefined),
      });
    }
  });

  it('says that newer steps are there, with the path', LIMIT, async () => {
    for (const lang of LANGS) {
      const c = await base.copy();
      for (const _ of [1, 2]) await c.note();
      const object = await c.logObject();
      const log = object.slice(c.dir.length + 1).replaceAll('\\', '/');
      const newest = readdirSync(object).filter((n) => /^v\d+$/u.test(n)).length;
      // What a sync leaves that brings the log of another device just now.
      const befall = (): void => {
        for (const name of ROOT_INVENTORY) copyFileSync(join(object, `v${newest - 2}`, name), join(object, name));
      };
      await saysWhy(lang, c, log, `${NEWER[lang]}${object}`, { befall });
    }
  });
});

describe('a working folder that cannot be deleted', () => {
  const COMMANDS: Readonly<Record<string, (c: TestCase) => readonly string[]>> = {
    'case note': (c) => ['case', 'note', c.dir, '--note', 'once'],
    custody: (c) => ['custody', captureIn(c), '--action', 'note', '--note', 'once'],
    'case add': (c) => ['case', 'add', c.dir, captures[1] as string],
  };
  /** Whether a step removes a working folder, not a lock (test helper). */
  const removesWork = (s: Step): boolean => s.op === 'rm' && /^\.ptp-staging\/(?!lock-)[^/]+$/u.test(s.path);

  for (const [name, args] of Object.entries(COMMANDS)) {
    it(`is in "leftFolders" of the JSON output, and missing there if all were deleted: ${name}`, LIMIT, async () => {
      for (const fails of [true, false]) {
        const c = await base.copy();
        const r = await saidWith(c.dir, { fault: (s) => (fails && removesWork(s) ? { at: 'before', code: 'EBUSY' } : undefined) }, args(c), { json: true });
        assert.equal(r.code, 0, r.text);
        const staging = c.path('.ptp-staging');
        const left = (existsSync(staging) ? readdirSync(staging) : []).filter((n) => !n.startsWith('lock-')).map((n) => join(staging, n)).sort();
        assert.equal(left.length > 0, fails, 'the fault left a folder behind');
        const told = eventsOf(r).filter((e) => Object.hasOwn(e, 'leftFolders'));
        assert.equal(told.length, fails ? 1 : 0, r.out);
        if (fails) assert.deepEqual([...(told[0]?.['leftFolders'] as string[])].sort(), left);
      }
    });
  }

  it('is in "leftFolders" of the error, too, if nothing could be stored', LIMIT, async () => {
    const c = await base.copy();
    const fault = (s: Step): Fault | undefined => (objectOf(s) !== undefined ? { at: 'before', code: 'EIO' } : removesWork(s) ? { at: 'before', code: 'EBUSY' } : undefined);
    const r = await saidWith(c.dir, { fault }, (COMMANDS['case note'] as (c: TestCase) => readonly string[])(c), { json: true });
    assert.equal(r.code, 2, r.text);
    const errors = eventsOf(r).filter((e) => e['event'] === 'error');
    const left = readdirSync(c.path('.ptp-staging')).filter((n) => !n.startsWith('lock-')).map((n) => join(c.path('.ptp-staging'), n));
    assert.equal(left.length, 1);
    assert.deepEqual(errors.map((e) => e['leftFolders']), [left], r.out);
  });
});

describe('"case migrate" that fails while it writes', () => {
  /** What the message begins with, word for word. */
  const TAKEN_BACK = {
    de: 'Umzug bzw. Öffnen ist gescheitert (z. B. keine Schreibrechte oder Laufwerk voll). Was das Werkzeug im Ziel abgelegt hatte, wurde zurückgenommen:',
    en: 'The move or opening failed (for example no permission to write, or the disk is full). What the tool had put into the target was taken back:',
  } as const;
  /** Words that would say that something may be stored. */
  const MAYBE = { de: /vielleicht|doppelt|wiederholen sie den befehl nicht/iu, en: /\bmay\b|twice|do not run the command again/iu } as const;

  /** Where a version fails: its own rename, done or not, or the inventory that follows it. */
  const PLACES: ReadonlyArray<readonly [what: string, on: 'version' | 'inventory', at: Fault['at']]> = [
    ['the version cannot be moved', 'version', 'before'],
    ['the version is moved, but an error is reported', 'version', 'after'],
    ['the inventory cannot be put in place after it', 'inventory', 'before'],
    ['the inventory is put in place, but an error is reported', 'inventory', 'after'],
  ];

  /**
   * What: A plan that fails at the version with that number, counted over the
   *   whole move; "versions" lists the objects of all versions moved.
   * Why: The first version of an object is stored in another way than the
   *   later ones, so each of them has to be tried.
   * Security/quality: Told from the steps of the very run.
   */
  function failAtVersion(number: number, on: 'version' | 'inventory', at: Fault['at']): { plan: Plan; versions: string[]; hit: () => number } {
    const versions: string[] = [];
    let hit = 0;
    const fault = (s: Step): Fault | undefined => {
      const object = objectOf(s);
      if (object !== undefined) versions.push(object);
      const here = on === 'version' ? object !== undefined : s.op === 'rename' && versions.length > 0 && (s.to ?? '').endsWith(`${versions.at(-1) as string}/inventory.json`);
      if (!here || versions.length !== number || hit > 0) return undefined;
      hit += 1;
      return { at, code: 'EIO' };
    };
    return { plan: { fault }, versions, hit: () => hit };
  }

  for (const [what, on, at] of PLACES) {
    it(`says that everything was taken back, at each version, and a new try works: ${what}`, LIMIT, async () => {
      const source = contents(older.dir);
      const whole = failAtVersion(0, on, at);
      const first = newPath('moved');
      const done = await saidWith(first, whole.plan, ['case', 'migrate', older.dir, first], {});
      assert.equal(done.code, 0, done.text);
      const count = whole.versions.length;
      assert.ok(count > new Set(whole.versions).size + 2, `some objects have more than one version: ${whole.versions.join(', ')}`);
      const failures: string[] = [];
      for (let number = 1; number <= count; number += 1) {
        const lang = LANGS[number % LANGS.length] as Lang;
        const target = newPath('moved');
        const { plan, hit } = failAtVersion(number, on, at);
        const r = await saidWith(target, plan, ['case', 'migrate', older.dir, target], { lang });
        const wrong = (why: string): void => void failures.push(`version ${number}, ${lang}: ${why}\n   code ${r.code}: ${r.text}`);
        if (hit() !== 1) wrong('the fault was not met');
        if (r.code !== 2) wrong('the move must fail');
        if (times(r.text, TAKEN_BACK[lang]) !== 1) wrong('that everything was taken back is said once');
        if (MAYBE[lang].test(r.text)) wrong('nothing may be stored, as all is taken back');
        if (!r.text.includes('EIO')) wrong('the real reason is named');
        if (existsSync(target)) wrong('the target is gone');
        if (changed(source, contents(older.dir)).length > 0) wrong('the older case is as before');
        // The first and a later version stand for all others here.
        if (number !== 1 && number !== count) continue;
        const again = await said(['case', 'migrate', older.dir, target], { lang });
        const check = await said(['case', 'check', target], { lang });
        if (again.code !== 0 || check.code !== 0 || !PASSED.test(check.text)) wrong(`a new try works: ${again.text}\n${check.text}`);
      }
      assert.deepEqual(failures, []);
    });
  }
});
