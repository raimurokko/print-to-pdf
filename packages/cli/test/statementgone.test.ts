/**
 * What: Tests a signed case in which one of its signed statements is lost,
 *   empty, changed by one character, or in whose place a link, a folder or a
 *   named pipe lies, and one that cannot be read: the check and the case
 *   report name it and go on to all else, and no command writes.
 * Why: Whoever removes a statement may have changed a capture, too. A check
 *   that ends at the statement hides that. And a new signature over such a
 *   case would cover up that one is gone, even if another one is still good.
 * Security/quality: The first and the last statement are looked at one by
 *   one. The second damage alone is checked first, so the comparison is with
 *   what the check says of it, not with words chosen here. After a refusal
 *   every entry is compared. A pipe is met by a second process with a limit.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { LANGS, type Lang, PASSED, said } from './support/checksaid.ts';
import { captureWithRecord, entriesOf, eventOf, exchange, HERE, NO_PIPES, type Runner, sampleCase, type Sample, saysNotReal, SecondProcess, stateOf } from './support/notreal.ts';
import { keyFile, LAYOUTS, type Layout, newKey, newPath, NO_LINKS, NO_LOCKING, removeAll, TestCase, withField } from './support/signing.ts';
import { putRegisterLine } from './support/signsteps.ts';

const { caseReportInput } = await import('../src/casereport.ts');

/** Longest time for one test. */
const LIMIT = { timeout: 600_000 } as const;

let sample: Sample;
let capture = '';
before(async () => {
  sample = await sampleCase('ocfl', true);
  capture = await captureWithRecord(newPath('captures'), 3);
}, LIMIT);
after(removeAll);

/** The first statement of the case, and the last one. */
const WHICH = ['first', 'last'] as const;
type Which = (typeof WHICH)[number];

/** The stored file of a statement, and its name in the case log's object (test helper). */
function statementOf(dir: string, which: Which): { readonly path: string; readonly name: string } {
  const found = entriesOf(dir).filter((n) => /\/content\/signatures\/\d+\.json$/u.test(n)).sort((a, b) => Number(/(\d+)\.json$/u.exec(a)?.[1]) - Number(/(\d+)\.json$/u.exec(b)?.[1]));
  assert.equal(found.length, 2, 'two statements');
  const entry = found.at(which === 'first' ? 0 : -1) as string;
  return { path: join(dir, ...entry.split('/')), name: entry.slice(entry.indexOf('signatures/')) };
}

/** What can happen to a statement. */
type Loss = 'missing' | 'empty' | 'changed by one character' | 'a folder' | 'a link' | 'a pipe';
const LOSSES: Readonly<Record<Loss, { readonly make: (path: string) => void; readonly skip?: string | false }>> = {
  missing: { make: (p) => rmSync(p) },
  empty: { make: (p) => writeFileSync(p, '') },
  'changed by one character': {
    make: (p) => {
      const text = readFileSync(p, 'utf8');
      const at = text.search(/[0-9a-f]{64}/u);
      assert.notEqual(at, -1, 'a hash is in it');
      writeFileSync(p, `${text.slice(0, at)}${text[at] === '0' ? '1' : '0'}${text.slice(at + 1)}`);
    },
  },
  'a folder': {
    make: (p) => {
      rmSync(p);
      mkdirSync(p);
    },
  },
  'a link': { make: (p) => void exchange(p, 'link'), skip: NO_LINKS },
  'a pipe': { make: (p) => void exchange(p, 'pipe'), skip: NO_PIPES },
};

/** A second damage somewhere else in the case, or none. */
const SECOND: Readonly<Record<string, (dir: string) => Promise<void>>> = {
  'nothing else': async () => {},
  'the object of a capture is gone': async (dir) => rmSync(captureObject(dir), { recursive: true }),
  'a capture is changed': async (dir) => {
    const pdf = entriesOf(dir).find((n) => n.endsWith('Page2_pdfa2u.pdf')) as string;
    writeFileSync(join(dir, ...pdf.split('/')), '%PDF-1.7 another one');
  },
};

/** The stored object of the second capture (test helper). */
function captureObject(dir: string): string {
  const pdf = entriesOf(dir).find((n) => n.endsWith('Page2_pdfa2u.pdf')) as string;
  return join(dir, ...pdf.slice(0, pdf.indexOf('/v1/')).split('/'));
}

/** The findings of a check about captures (test helper). */
const aboutCaptures = (event: Readonly<Record<string, unknown>>): object => Object.fromEntries(['missing', 'changed', 'invalid', 'filesLost'].map((f) => [f, event[f] ?? []]));

/** Runs the work with a second process if a pipe is in the case, else here (test helper). */
async function withRunner(loss: Loss, work: (run: Runner, second: SecondProcess | undefined) => Promise<void>): Promise<void> {
  if (loss !== 'a pipe') return work(HERE, undefined);
  const second = await new SecondProcess(sample.c.dir).ready();
  try {
    await work((args, how) => second.said(args, how), second);
  } finally {
    await second.end();
  }
}

/** Whether the case report would show the case as whole, and its findings (test helper). */
async function reportOf(dir: string, lang: Lang, second: SecondProcess | undefined): Promise<{ readonly ok: boolean; readonly problems: readonly string[] }> {
  if (second === undefined) return (await caseReportInput(dir, { locale: lang })).check;
  const answer = await second.ask({ report: dir, lang });
  assert.ok('report' in answer, `the report is made: ${JSON.stringify(answer)}`);
  return answer.report;
}

describe('the check of a case with a statement that is gone or damaged', () => {
  for (const [loss, { make, skip }] of Object.entries(LOSSES) as Array<[Loss, (typeof LOSSES)[Loss]]>) for (const which of WHICH) for (const [damage, also] of Object.entries(SECOND)) {
    it(`names the ${which} statement, and goes on: ${loss}, ${damage}`, { ...LIMIT, skip: skip ?? false }, async () => {
      // What the check says of the second damage alone.
      const other = await sample.c.copy();
      await also(other.dir);
      const alone = eventOf(await said(['case', 'check', other.dir], { json: true }));
      const reportAlone = (await caseReportInput(other.dir, { locale: 'en' })).check;
      assert.equal(alone['ok'], damage === 'nothing else');

      const c = await sample.c.copy();
      const { path, name } = statementOf(c.dir, which);
      await also(c.dir);
      make(path);
      await withRunner(loss, async (run, second) => {
        const json = await run(['case', 'check', c.dir], { json: true });
        const event = eventOf(json);
        assert.deepEqual([json.code, event['ok']], [1, false], 'the check fails (JSON)');
        assert.deepEqual(aboutCaptures(event), aboutCaptures(alone), 'the captures are checked as without this damage');
        assert.ok(JSON.stringify(event).includes(name), `JSON names it: ${JSON.stringify(event)}`);
        const real = loss !== 'a link' && loss !== 'a pipe';
        // A real folder where a file belongs may be called either.
        if (loss !== 'a folder') assert.deepEqual(event['notReal'], real ? undefined : [path]);
        for (const lang of LANGS) {
          const r = await run(['case', 'check', c.dir], { lang });
          assert.equal(r.code, 1, r.text);
          assert.doesNotMatch(r.text, PASSED);
          assert.ok(r.text.replaceAll('\\', '/').includes(name), `the statement is named: ${r.text}`);
          if (!real) saysNotReal(r.text, lang, [path]);
        }
        const report = await reportOf(c.dir, 'en', second);
        assert.equal(report.ok, false, 'the report shows the case as failed');
        assert.ok(report.problems.some((p) => p.replaceAll('\\', '/').includes(name)), `with the statement: ${JSON.stringify(report.problems)}`);
        // The folder of the capture is what both findings have in common.
        if (reportAlone.problems.some((p) => p.includes(sample.folders[1]))) assert.ok(report.problems.some((p) => p.includes(sample.folders[1])), `and the other damage: ${JSON.stringify(report.problems)}`);
        else assert.equal(damage, 'nothing else', `the damage alone is in the report: ${JSON.stringify(reportAlone.problems)}`);
      });
    });
  }
});

/** The commands that write into a case or make a new one of it. */
const WRITING: Readonly<Record<string, (c: TestCase, target: string) => readonly string[]>> = {
  'case sign': (c) => ['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'],
  'case note': (c) => ['case', 'note', c.dir, '--note', 'afterwards'],
  'case add': (c) => ['case', 'add', c.dir, capture],
  'case remove': (c) => ['case', 'remove', c.dir, sample.folders[1]],
  'case hand-over': (c) => ['case', 'hand-over', c.dir, '--to', 'Court'],
  'case role': (c) => ['case', 'role', c.dir, '--actor', 'Kim', '--role', 'examiner'],
  custody: (c) => ['custody', join(c.dir, sample.folders[0]), '--action', 'note', '--note', 'afterwards'],
  'case encrypt': (c, target) => ['case', 'encrypt', c.dir, target, '--passphrase', 'env:PP'],
};

/** Runs every command that writes and gives what was wrong, by command (test helper). */
async function notRefused(c: TestCase, run: Runner, state: () => Promise<unknown>): Promise<string[]> {
  const wrong: string[] = [];
  for (const [i, [name, args]] of Object.entries(WRITING).entries()) {
    const before = await state();
    try {
      const r = await run(args(c, newPath('target')), { lang: LANGS[i % LANGS.length] as Lang });
      assert.equal(r.code, 2, r.text);
      assert.deepEqual(await state(), before, 'nothing in the case changes');
    } catch (error) {
      wrong.push(`${name}: ${(error as Error).message.replace(/\s+/gu, ' ').slice(0, 300)}`);
    }
  }
  return wrong;
}

describe('the commands that write, on a case with a statement that is gone or damaged', () => {
  it('work on the whole case', LIMIT, async () => {
    for (const [name, args] of Object.entries(WRITING)) {
      const c = await sample.c.copy();
      const r = await said(args(c, newPath('target')), { env: c.env });
      assert.equal(r.code, 0, `${name}: ${r.text}`);
    }
  });

  for (const [loss, { make, skip }] of Object.entries(LOSSES) as Array<[Loss, (typeof LOSSES)[Loss]]>) for (const which of WHICH) {
    it(`refuse, although the other statement is good: the ${which} one, ${loss}`, { ...LIMIT, skip: skip ?? false }, async () => {
      const c = await sample.c.copy();
      make(statementOf(c.dir, which).path);
      await withRunner(loss, async (run) => assert.deepEqual(await notRefused(c, run, () => stateOf(c.dir)), []));
    });
  }
});

/** What is said of something that cannot be read, up to the path. */
const UNREAD: Readonly<Record<Lang, string>> = {
  de: 'Ein Teil der Akte ist nicht lesbar. Prüfen Sie die Leserechte und das Laufwerk, und starten Sie den Befehl noch einmal: ',
  en: 'Part of the case cannot be read. Check the read permission and the drive, then run the command again: ',
};

describe('a statement that cannot be read', { skip: NO_LOCKING }, () => {
  for (const which of WHICH) {
    it(`is called unread, neither missing nor wrong, and no command writes: the ${which} one`, LIMIT, async () => {
      const c = await sample.c.copy();
      const { path } = statementOf(c.dir, which);
      const { mode } = statSync(path);
      const before = await stateOf(c.dir);
      chmodSync(path, 0);
      try {
        const json = await said(['case', 'check', c.dir], { json: true });
        const event = eventOf(json);
        assert.deepEqual([json.code, event['ok'], event['unreadable']], [1, false, [path]]);
        assert.deepEqual(aboutCaptures(event), { missing: [], changed: [], invalid: [], filesLost: [] });
        for (const lang of LANGS) {
          const r = await said(['case', 'check', c.dir], { lang });
          assert.equal(r.code, 1, r.text);
          assert.ok(r.text.includes(`${UNREAD[lang]}${path}`), r.text);
          assert.doesNotMatch(r.text, /fehlt|fehlen|entfernt|gültige Signatur|missing|removed|valid signature/iu);
        }
        const report = await reportOf(c.dir, 'en', undefined);
        assert.equal(report.ok, false);
        assert.ok(report.problems.some((p) => p.includes(path)), JSON.stringify(report.problems));
        assert.doesNotMatch(report.problems.join('\n'), /missing|removed|valid signature/iu);
        // Kinds and names only, as the content cannot be read now.
        assert.deepEqual(await notRefused(c, HERE, async () => entriesOf(c.dir)), []);
      } finally {
        chmodSync(path, mode & 0o777);
      }
      assert.deepEqual(await stateOf(c.dir), before, 'nothing in the case changed');
      const whole = await said(['case', 'check', c.dir]);
      assert.equal(whole.code, 0, `whole once it can be read: ${whole.text}`);
    });
  }
});

describe('a statement that cannot be read, in a case in the older layout', { skip: NO_LOCKING }, () => {
  let older: Sample;
  before(async () => {
    older = await sampleCase('folder', true);
  }, LIMIT);

  for (const [what, entry] of [['the older one', 'signatures/1.json'], ['the newest one', 'signatures/4.json'], ['the whole folder', 'signatures']] as const) {
    for (const damaged of [false, true]) {
      it(`is called unread, neither missing nor changed, and the check goes on: ${what}${damaged ? ', and a capture is changed' : ''}`, LIMIT, async () => {
        const c = await older.c.copy();
        if (damaged) writeFileSync(join(c.dir, older.folders[1], 'Page2_pdfa2u.pdf'), '%PDF-1.7 another one');
        const alone = eventOf(await said(['case', 'check', c.dir], { json: true }));
        assert.deepEqual([alone['ok'], alone['invalid']], [!damaged, damaged ? [older.folders[1]] : []], 'without the lock');
        const path = c.path(entry);
        const { mode } = statSync(path);
        chmodSync(path, 0);
        try {
          const json = await said(['case', 'check', c.dir], { json: true });
          const event = eventOf(json);
          assert.deepEqual([json.code, event['ok'], event['unreadable'], Object.hasOwn(event, 'notReal')], [1, false, [path], false]);
          assert.deepEqual(aboutCaptures(event), aboutCaptures(alone), 'the captures are checked all the same');
          for (const lang of LANGS) {
            const r = await said(['case', 'check', c.dir], { lang });
            assert.equal(r.code, 1, r.text);
            assert.ok(r.text.includes(`${UNREAD[lang]}${path}`), r.text);
            // "Not unchanged" is in the first line of every failed check.
            assert.doesNotMatch(r.text, /fehlt|fehlen|entfernt|geändert|gültige Signatur|missing|removed|(?<!un)changed|valid signature/iu);
            if (damaged) assert.ok(r.text.includes(older.folders[1]), `the other damage is named: ${r.text}`);
          }
        } finally {
          chmodSync(path, mode & 0o777);
        }
      });
    }
  }
});

/** Two ways in which nobody can say what a statement holds: it is there, but not looked at. */
type Unseen = 'a link' | 'not readable';
const UNSEEN: Readonly<Record<Unseen, { readonly field: 'notReal' | 'unreadable'; readonly skip: string | false }>> = {
  'a link': { field: 'notReal', skip: NO_LINKS },
  'not readable': { field: 'unreadable', skip: NO_LOCKING },
};

/** Puts a link in the place of an entry or takes the right to read it; gives the way back (test helper). */
function hide(path: string, how: Unseen): () => void {
  if (how === 'a link') return exchange(path, 'link');
  const { mode } = statSync(path);
  chmodSync(path, 0);
  return () => chmodSync(path, mode & 0o777);
}

/** The one path on the disk with this end, with the folders of the storage if there are any (test helper). */
function pathOf(dir: string, end: string): string {
  const found = entriesOf(dir).filter((n) => n === end || n.endsWith(`/content/${end}`));
  assert.equal(found.length, 1, `${end} is there once`);
  return join(dir, ...(found[0] as string).split('/'));
}

/** Shows that a text names the hidden entry, and in the right way (test helper). */
function namesUnseen(text: string, lang: Lang, how: Unseen, path: string): void {
  if (how === 'a link') saysNotReal(text, lang, [path]);
  else assert.ok(text.includes(`${UNREAD[lang]}${path}`), text);
}

/** The signature part of what the check gives as JSON (test helper). */
const signaturesOf = (event: Readonly<Record<string, unknown>>): Readonly<Record<string, unknown>> => {
  assert.ok(typeof event['signatures'] === 'object' && event['signatures'] !== null, 'the signatures are checked');
  return event['signatures'] as Readonly<Record<string, unknown>>;
};

/** What the check says if there is surely no statement; here nobody can know. */
const NO_STATEMENT = /no valid signature|key-holder line without|Signatures are missing|Signaturen fehlen|were removed|wurden entfernt/iu;

describe('up to which event the signature is valid, if a statement was not looked at', () => {
  /** How the line begins, up to the number of the event. */
  const VALID: Readonly<Record<Lang, string>> = { de: 'Signatur der Akte: gültig bis Ereignis ', en: 'Case signature: valid up to event ' };
  const signed = {} as Record<Layout, Sample>;
  before(async () => {
    for (const layout of LAYOUTS) signed[layout] = await sampleCase(layout, true);
  }, LIMIT);

  /** The lines of a text that say up to which event the signature is valid (test helper). */
  const validLines = (text: string, lang: Lang): string[] => text.split('\n').filter((l) => l.includes(VALID[lang]));

  for (const layout of LAYOUTS) for (const [how, { field, skip }] of Object.entries(UNSEEN) as Array<[Unseen, (typeof UNSEEN)[Unseen]]>) {
    it(`is not said if it is the newest one, and no signing is advised: ${how} (${layout})`, { ...LIMIT, skip }, async () => {
      // The older statement alone would say that the later events have no
      // signature. Signing them again would cover up what happened.
      const c = await signed[layout].c.copy();
      const path = pathOf(c.dir, 'signatures/4.json');
      const back = hide(path, how);
      try {
        const event = eventOf(await said(['case', 'check', c.dir], { json: true }));
        assert.deepEqual([event['ok'], event[field]], [false, [path]]);
        assert.equal(signaturesOf(event)['newerUnread'], true);
        for (const lang of LANGS) {
          const r = await said(['case', 'check', c.dir], { lang });
          assert.equal(r.code, 1, r.text);
          namesUnseen(r.text, lang, how, path);
          assert.deepEqual(validLines(r.text, lang), [], r.text);
          assert.doesNotMatch(r.text, /case sign\b|gültig bis|valid up to/iu);
        }
      } finally {
        back();
      }
    });

    it(`is said as in the whole case if it is only the older one: ${how} (${layout})`, { ...LIMIT, skip }, async () => {
      const c = await signed[layout].c.copy();
      const whole = {} as Record<Lang, string[]>;
      for (const lang of LANGS) {
        const r = await said(['case', 'check', c.dir], { lang });
        whole[lang] = validLines(r.text, lang);
        assert.equal(whole[lang].length, 1, r.text);
        assert.ok(whole[lang][0]?.includes(`${VALID[lang]}4. `), r.text);
      }
      const path = pathOf(c.dir, 'signatures/1.json');
      const back = hide(path, how);
      try {
        const event = eventOf(await said(['case', 'check', c.dir], { json: true }));
        assert.deepEqual([event['ok'], event[field]], [false, [path]]);
        const signatures = signaturesOf(event);
        assert.deepEqual([signatures['signedUpTo'], signatures['unsignedAfter'], Object.hasOwn(signatures, 'newerUnread')], [4, 0, false]);
        for (const lang of LANGS) {
          const r = await said(['case', 'check', c.dir], { lang });
          assert.equal(r.code, 1, r.text);
          namesUnseen(r.text, lang, how, path);
          assert.deepEqual(validLines(r.text, lang), whole[lang], r.text);
        }
      } finally {
        back();
      }
    });
  }

  /** The folders above the newest statement that can be a link, as the part of its path that is left out. */
  const ABOVE: Readonly<Record<Layout, Readonly<Record<string, string>>>> = {
    folder: { 'the folder of the statements': '/4.json' },
    ocfl: { 'the folder of the statements': '/4.json', 'the content of the version': '/signatures/4.json', 'the folder of the version': '/content/signatures/4.json' },
  };
  /** What is left of the statements where the link leads to. */
  const BEHIND: Readonly<Record<string, (statements: string) => void>> = {
    'all is there': () => {},
    'the newest statement is gone': (d) => rmSync(join(d, '4.json')),
    'no statement is there': (d) => {
      rmSync(d, { recursive: true });
      mkdirSync(d);
    },
  };

  for (const layout of LAYOUTS) for (const [folder, rest] of Object.entries(ABOVE[layout])) for (const [left, make] of Object.entries(BEHIND)) {
    it(`is not said if a folder above the newest one is a link: ${folder}, ${left} (${layout})`, { ...LIMIT, skip: NO_LINKS }, async () => {
      // What lies behind the link is not surely of the case: neither what is
      // there nor what is missing there says anything about its signature.
      const c = await signed[layout].c.copy();
      const statement = pathOf(c.dir, 'signatures/4.json');
      const path = statement.slice(0, -join(rest).length);
      exchange(path, 'link');
      make(realpathSync(join(statement, '..')));
      const event = eventOf(await said(['case', 'check', c.dir], { json: true }));
      assert.deepEqual([event['ok'], event['notReal'], Object.hasOwn(event, 'unreadable')], [false, [path], false]);
      const signatures = signaturesOf(event);
      assert.deepEqual([signatures['problems'], Object.hasOwn(signatures, 'finding'), signatures['newerUnread']], [[], false, true]);
      assert.deepEqual(aboutCaptures(event), { missing: [], changed: [], invalid: [], filesLost: [] });
      for (const lang of LANGS) {
        const r = await said(['case', 'check', c.dir], { lang });
        assert.equal(r.code, 1, r.text);
        namesUnseen(r.text, lang, 'a link', path);
        assert.deepEqual(validLines(r.text, lang), [], r.text);
        assert.doesNotMatch(r.text, /case sign\b/iu);
        assert.doesNotMatch(r.text, NO_STATEMENT);
      }
    });
  }
});

describe('the only statement of a case, if it was not looked at', () => {
  /**
   * What: A case with one statement, made for the line that registers a
   *   device, or for its first line.
   * Why: A line that registers a device needs its own statement, so a second
   *   finding could name it.
   * Security/quality: The key is named in case.json only after its statement
   *   is stored, as the tool does it.
   */
  async function withOne(layout: Layout, register: boolean): Promise<{ readonly c: TestCase; readonly name: string }> {
    const c = await TestCase.make(layout);
    if (register) await putRegisterLine(c);
    const key = newKey((await c.state()).caseId);
    const full = withField(c.json, key);
    c.putKeyFile(await keyFile(key));
    await c.putStatement(key, { caseJson: full, purpose: register ? 'keyholder-line' : 'state' });
    c.json = full;
    return { c, name: `signatures/${register ? 2 : 1}.json` };
  }

  for (const layout of LAYOUTS) for (const register of [false, true]) {
    const lines = register ? 'for a registered device' : 'for the first line';
    it(`would be missed if it were gone: ${lines} (${layout})`, LIMIT, async () => {
      // Shows that the pattern below fits what the check can say.
      const { c, name } = await withOne(layout, register);
      const whole = await said(['case', 'check', c.dir], { json: true });
      assert.deepEqual([whole.code, eventOf(whole)['ok']], [0, true], whole.text);
      rmSync(pathOf(c.dir, name));
      const signatures = signaturesOf(eventOf(await said(['case', 'check', c.dir], { json: true })));
      assert.equal(signatures['finding'], 'no-statement');
      const problems = (signatures['problems'] as string[]).join('\n');
      assert.match(problems, NO_STATEMENT);
      assert.equal(problems.includes('key-holder line without its signature'), register);
    });

    for (const [how, { field, skip }] of Object.entries(UNSEEN) as Array<[Unseen, (typeof UNSEEN)[Unseen]]>) for (const what of ['the file', 'the folder'] as const) {
        // In the storage, a folder that cannot be listed ends the whole check.
        if (what === 'the folder' && how === 'not readable' && layout === 'ocfl') continue;
      it(`is not called missing: ${what} is ${how}, ${lines} (${layout})`, { ...LIMIT, skip }, async () => {
        const { c, name } = await withOne(layout, register);
        const path = pathOf(c.dir, what === 'the file' ? name : 'signatures');
        const back = hide(path, how);
        try {
          const json = await said(['case', 'check', c.dir], { json: true });
          const event = eventOf(json);
          const other = field === 'notReal' ? 'unreadable' : 'notReal';
          assert.deepEqual([json.code, event['ok'], event[field], Object.hasOwn(event, other)], [1, false, [path], false]);
          const signatures = signaturesOf(event);
          assert.deepEqual([signatures['problems'], Object.hasOwn(signatures, 'finding'), signatures['newerUnread']], [[], false, true]);
          assert.deepEqual(aboutCaptures(event), { missing: [], changed: [], invalid: [], filesLost: [] });
          for (const lang of LANGS) {
            const r = await said(['case', 'check', c.dir], { lang });
            assert.equal(r.code, 1, r.text);
            namesUnseen(r.text, lang, how, path);
            assert.doesNotMatch(r.text, NO_STATEMENT);
            assert.doesNotMatch(r.text, /case sign\b|gültig bis|valid up to/iu);
          }
        } finally {
          back();
        }
      });
    }
  }
});
