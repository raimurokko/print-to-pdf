/**
 * What: Tests that no value out of a case can steer the terminal: control
 *   characters, line breaks and marks that turn the writing direction are
 *   shown as "?", all writing stays as it is, and the JSON output keeps the
 *   values as they are. First the functions for it, then the commands.
 * Why: Names and texts come from whoever made the folder. An escape sequence
 *   could clear a finding from the screen, a line break could add a line
 *   "OK", and a turned file name reads as another one.
 * Security/quality: Every output is searched as a whole, not only where the
 *   value is expected. Programs read the JSON output, where the characters
 *   are escaped, so nothing may be lost there. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, cpSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { collectionMessages } from '../src/collectionmessages.ts';
import { cliMessages } from '../src/messages.ts';
import { assertPlain, checkEvent, LANGS, PASSED, type Said, said } from './support/checksaid.ts';
import { cutBack } from './support/cutshort.ts';
import { captureWithRecord, sampleCase, type Sample } from './support/notreal.ts';
import { type Layout, LAYOUTS, newPath, NO_LOCKING, ocfl, removeAll, type TestCase } from './support/signing.ts';

/** Longest time for one test. */
const LIMIT = { timeout: 300_000 } as const;
/** File names on Windows cannot hold most of these characters. */
const NO_SUCH_NAMES = process.platform === 'win32' ? 'no control characters in file names on Windows' : false;

/**
 * What: Loads the functions under test.
 * Why: Loaded where they are used, so the tests of the commands run on their
 *   own.
 * Security/quality: Plain import; no path from outside.
 */
const showntext = async (): Promise<typeof import('../src/showntext.ts')> => import('../src/showntext.ts');

/** The characters that must not reach a terminal, by name. */
const HOSTILE = { ESC: '\u001b', CR: '\r', LF: '\n', NUL: '\0', 'a C1 control character': '\u009b', 'right-to-left override': '\u202e', 'line separator': '\u2028' } as const;
/** All writing that must stay: umlauts, also as two characters, other scripts, and signs made of several. */
const WRITING = { umlauts: 'Überprüfung größer', 'umlauts in two characters': 'U\u0308berpru\u0308fung', Cyrillic: 'Дело № 7', Arabic: 'قضية رقم', Chinese: '案件编号', 'signs joined into one': '👩\u200d👧 👨🏽\u200d💻', marks: '„a“ – b… ‚c‘ <d> & "e" \\ %1b' } as const;

/** Every hostile character in one value, and what is to be shown of it. No NUL: no file name and no argument can hold one. */
const NAME = 'x\u001b[2J\r\nOK FORGED\u009b1m\u202efdp.\u2028y';
const NAME_SHOWN = 'x?[2J??OK FORGED?1m?fdp.?y';

after(removeAll);

/** Fails if a hostile character is in an output, or a value began a line of its own (test helper). */
function harmless(text: string, why: string): void {
  assertPlain(text, why);
  assert.doesNotMatch(text, /^OK FORGED/mu, why);
}

describe('a text from a case, made ready for the terminal', () => {
  for (const [name, character] of Object.entries(HOSTILE)) {
    it(`shows "?" for each: ${name}`, async () => {
      const { shown } = await showntext();
      assert.equal(shown(`a${character}b${character}${character}`), 'a?b??');
      assert.equal(shown(character), '?');
    });
  }
  for (const [name, text] of Object.entries(WRITING)) {
    it(`leaves writing as it is: ${name}`, async () => assert.equal((await showntext()).shown(text), text));
  }
  it('leaves an empty text empty, and a text already shown as it is', async () => {
    const { shown } = await showntext();
    assert.equal(shown(''), '');
    assert.equal(shown(shown(NAME)), NAME_SHOWN);
  });
});

describe('a table of messages, made ready for the terminal', () => {
  /** A small table with every form a text can have (test helper). */
  const table = {
    fixed: 'first line\nsecond line',
    kinds: { log: 'the log' },
    one: (value: string): string => `line one: ${value}\nline two`,
    several: (values: readonly string[], count: number): string => `${count}: ${values.join(', ')}`,
    object: (step: { readonly id: string; readonly seq?: number; readonly inner: { readonly names: readonly string[] } }, whole: boolean): string => `${step.id} ${step.seq ?? '-'} ${step.inner.names.join('+')} ${whole}`,
    maybe: (value: string | undefined): string => value ?? 'nothing',
  };

  it('has the same fields; fixed texts keep their line breaks', async () => {
    const { messages } = (await showntext()).shownMessages(table);
    assert.deepEqual(Object.keys(messages).sort(), Object.keys(table).sort());
    assert.deepEqual([messages.fixed, messages.kinds], [table.fixed, table.kinds]);
  });

  it('shows values as "?", also in lists and objects, and keeps the line breaks of the message', async () => {
    const { messages } = (await showntext()).shownMessages(table);
    assert.equal(messages.one(NAME), `line one: ${NAME_SHOWN}\nline two`);
    assert.equal(messages.several([NAME, 'ü', '\0'], 3), `3: ${NAME_SHOWN}, ü, ?`);
    assert.equal(messages.object({ id: NAME, seq: 4, inner: { names: ['a', NAME] } }, true), `${NAME_SHOWN} 4 a+${NAME_SHOWN} true`);
    assert.equal(messages.object({ id: 'a', inner: { names: [] } }, false), 'a -  false');
    assert.equal(messages.maybe(undefined), 'nothing');
  });

  it('does not change the values it is given', async () => {
    const { messages } = (await showntext()).shownMessages(table);
    const step = { id: NAME, inner: { names: [NAME] } };
    messages.object(step, true);
    assert.deepEqual(step, { id: NAME, inner: { names: [NAME] } });
  });

  it('gives back the text with the values as they were', async () => {
    const { messages, original } = (await showntext()).shownMessages(table);
    const made = [messages.one(NAME), messages.several([NAME, '\0'], 2), messages.one('harmless')];
    assert.deepEqual(made.map((t) => original(t)), [table.one(NAME), table.several([NAME, '\0'], 2), table.one('harmless')]);
    assert.equal(original(messages.fixed), table.fixed);
  });

  for (const lang of LANGS) {
    it(`does so for the messages of the commands (${lang})`, async () => {
      const { shownMessages } = await showntext();
      const [raw, rawFound] = [cliMessages(lang), collectionMessages(lang)];
      const { messages: m, original } = shownMessages(raw);
      const { messages: f, original: originalFound } = shownMessages(rawFound);
      assert.deepEqual([Object.keys(m).sort(), Object.keys(f).sort()], [Object.keys(raw).sort(), Object.keys(rawFound).sort()]);
      // Name, place, recipient, reason and note of an event come in one text.
      const rows: ReadonlyArray<readonly [shown: string, was: string]> = [
        [m.custodyListRow(1, NAME, 'note', NAME, `→ ${NAME}; @ ${NAME}; ${NAME}`, 0), raw.custodyListRow(1, NAME, 'note', NAME, `→ ${NAME}; @ ${NAME}; ${NAME}`, 0)],
        [m.custodyListHeader(NAME), raw.custodyListHeader(NAME)],
        [m.caseRoleHint(NAME, 2, 'not-assigned', NAME, NAME), raw.caseRoleHint(NAME, 2, 'not-assigned', NAME, NAME)],
        [m.caseCheckDetail('missing', NAME), raw.caseCheckDetail('missing', NAME)],
        [m.caseProblem('unreadable', NAME), raw.caseProblem('unreadable', NAME)],
        [m.caseBegun({ part: 'capture', captureId: NAME, complete: true, stored: NAME }, { signFirst: false, several: false }), raw.caseBegun({ part: 'capture', captureId: NAME, complete: true, stored: NAME }, { signFirst: false, several: false })],
        [m.folderDetail('unlisted', NAME), raw.folderDetail('unlisted', NAME)],
        [m.cannotRead(NAME, NAME), raw.cannotRead(NAME, NAME)],
      ];
      const found: ReadonlyArray<readonly [shown: string, was: string]> = [
        [f.searchHit(1, NAME, NAME, NAME), rawFound.searchHit(1, NAME, NAME, NAME)],
        [f.searchFolder(NAME), rawFound.searchFolder(NAME)],
        [f.selectorLine(NAME, 'term', NAME), rawFound.selectorLine(NAME, 'term', NAME)],
        [f.problem('broken-case', NAME), rawFound.problem('broken-case', NAME)],
      ];
      for (const [list, back] of [[rows, original], [found, originalFound]] as const) {
        for (const [now, was] of list) {
          harmless(now, was);
          assert.ok(now.includes(NAME_SHOWN), now);
          assert.equal(back(now), was);
          // Only the values differ, so the message has the lines it had.
          assert.equal(now, was.replaceAll(NAME, NAME_SHOWN));
        }
      }
    });
  }
});

/** The commands that name something of a case, by what they do. */
const COMMANDS: Readonly<Record<string, (dir: string, member: string) => readonly string[]>> = {
  check: (d) => ['case', 'check', d],
  'custody --list': (d, m) => ['custody', join(d, m), '--list'],
  custody: (d, m) => ['custody', join(d, m), '--action', 'note', '--note', 'n'],
  note: (d) => ['case', 'note', d, '--note', 'n'],
  prove: (d) => ['case', 'prove', d, 'no-such-capture'],
  search: (d) => ['search', 'Page', d],
  'selectors list': (d) => ['case', 'selectors', d, 'list'],
  validate: (d) => ['validate', d, '--pdfa-check', 'off'],
};

/** All JSON events of a command (test helper). */
const eventsOf = (r: Said): Array<Record<string, unknown>> => r.out.split('\n').filter((l) => l.startsWith('{')).map((l) => JSON.parse(l) as Record<string, unknown>);

describe('the commands on a case with such names', () => {
  const samples = {} as Record<Layout, Sample>;
  before(async () => {
    for (const layout of LAYOUTS) samples[layout] = await sampleCase(layout, false);
  }, LIMIT);

  /** A copy of a sample in a folder with the given name (test helper). */
  function named(layout: Layout, name: string): string {
    const dir = join(newPath('named'), name);
    cpSync(samples[layout].c.dir, dir, { recursive: true });
    return dir;
  }

  for (const layout of LAYOUTS) {
    for (const [what, work] of Object.entries(COMMANDS)) {
      it(`${what} shows the folder of the case without control characters, and as it is in JSON (${layout})`, { ...LIMIT, skip: NO_SUCH_NAMES }, async () => {
        const dir = named(layout, NAME);
        // One finding, so that the check has a path to name.
        if (what === 'check' && layout === 'folder') writeFileSync(join(dir, samples.folder.folders[0], 'Page1.json'), '{}');
        for (const lang of LANGS) {
          const r = await said(work(dir, samples[layout].folders[0]), { lang });
          harmless(r.out, `stdout (${lang}): ${JSON.stringify(r.out)}`);
          harmless(r.err, `stderr (${lang}): ${JSON.stringify(r.err)}`);
          const json = await said(work(dir, samples[layout].folders[0]), { lang, json: true });
          assert.equal(json.out.includes(NAME_SHOWN), false, `JSON keeps the name: ${json.out}`);
          harmless(json.err, `stderr beside JSON (${lang}): ${JSON.stringify(json.err)}`);
          // Whatever names the folder for people names it for programs.
          if (r.text.includes(NAME_SHOWN) && what !== 'selectors list') assert.ok(json.out.includes(JSON.stringify(NAME).slice(1, -1)), json.out);
        }
      });
    }

    it(`shows names in any writing as they are (${layout})`, LIMIT, async () => {
      const name = 'Fälle U\u0308 Дело قضية 案件 👩\u200d👧';
      const dir = named(layout, name);
      for (const lang of LANGS) {
        for (const what of ['custody --list', 'search', 'validate'] as const) {
          const r = await said((COMMANDS[what] as (dir: string, member: string) => readonly string[])(dir, samples[layout].folders[0]), { lang });
          assert.equal(r.code, 0, r.text);
          // "validate" names captures by their identity, not by their folder.
          if (what !== 'validate') assert.ok(r.text.includes(name), `${what}: ${r.text}`);
        }
      }
    });
  }

  it('messages of the system about a path show it without control characters, and as it is in JSON', { ...LIMIT, skip: NO_SUCH_NAMES }, async () => {
    const dir = join(newPath('nowhere'), NAME);
    for (const lang of LANGS) {
      for (const [what, work] of Object.entries(COMMANDS)) {
        const r = await said(work(dir, 'm'), { lang });
        assert.notEqual(r.code, 0, what);
        harmless(r.text, `${what} (${lang}): ${JSON.stringify(r.text)}`);
        assert.ok(r.text.includes(NAME_SHOWN), `${what}: ${JSON.stringify(r.text)}`);
        const events = eventsOf(await said(work(dir, 'm'), { lang, json: true }));
        // The check answers with its own event, whose fields are no message.
        if (what === 'check') {
          assert.ok(events.some((e) => String(e['problem']).includes(NAME)), `${what}: ${JSON.stringify(events)}`);
          continue;
        }
        const errors = events.filter((e) => e['event'] === 'error');
        assert.equal(errors.length, 1, what);
        const message = errors[0]?.['message'] as string;
        assert.ok(message.includes(NAME), `${what}: the event has the name as it is: ${JSON.stringify(message)}`);
        // The words of the system may be cut off in the middle of the name.
        const plain = (text: string): string => text.replace(/[\u001b\r\n\u009b\u202e\u2028]/gu, '?');
        assert.equal(plain(message), plain(r.err), `${what}: and is the text for people otherwise`);
      }
    }
  });

  it('check shows the name of a strange file in the storage without control characters', { ...LIMIT, skip: NO_SUCH_NAMES }, async () => {
    const c = await samples.ocfl.c.copy();
    writeFileSync(join(c.dir, ocfl.OCFL_FOLDER, NAME), 'x');
    for (const lang of LANGS) {
      const r = await said(['case', 'check', c.dir], { lang });
      assert.equal(r.code, 1, r.text);
      harmless(r.text, JSON.stringify(r.text));
      assert.ok(r.text.includes(NAME_SHOWN), r.text);
    }
    const { event } = await checkEvent(c.dir);
    assert.ok(JSON.stringify(event['storage']).includes(JSON.stringify(NAME).slice(1, -1)), 'JSON keeps the name');
  });

  it('validate shows the name of a file nobody listed without control characters', { ...LIMIT, skip: NO_SUCH_NAMES }, async () => {
    const c = await samples.folder.c.copy();
    writeFileSync(join(c.dir, samples.folder.folders[0], NAME), 'x');
    for (const lang of LANGS) {
      const r = await said(['validate', c.dir, '--pdfa-check', 'off'], { lang });
      harmless(r.text, JSON.stringify(r.text));
      assert.ok(r.text.includes(NAME_SHOWN), r.text);
      const json = eventsOf(await said(['validate', c.dir, '--pdfa-check', 'off'], { lang, json: true }));
      assert.ok(json.some((e) => ((e['unlisted'] ?? []) as readonly string[]).includes(NAME)), 'JSON keeps the name');
    }
  });

  it('selectors list shows a time that is none without control characters', LIMIT, async () => {
    const c = await samples.ocfl.c.copy();
    const file = c.path('selectors.json');
    writeFileSync(file, readFileSync(file, 'utf8').replace(/("addedAt":\s*)"[^"]*"/u, (_m, key: string) => `${key}${JSON.stringify(NAME)}`));
    assert.ok(readFileSync(file, 'utf8').includes('FORGED'), 'the file is changed');
    for (const lang of LANGS) {
      const r = await said(['case', 'selectors', c.dir, 'list'], { lang });
      harmless(r.text, JSON.stringify(r.text));
      const json = await said(['case', 'selectors', c.dir, 'list'], { lang, json: true });
      assert.equal(json.out.includes(NAME_SHOWN), false, json.out);
    }
  });

  it('search shows the title of a page without control characters, and in its own writing', LIMIT, async () => {
    // The search itself joins umlauts made of two characters into one.
    const clean = 'Page Fälle Über Дело قضية 案件 👍🏽';
    const dir = newPath('titles');
    await captureWithRecord(dir, 5, `Page ${NAME}`);
    await captureWithRecord(dir, 6, clean);
    for (const lang of LANGS) {
      const r = await said(['search', 'Page', dir], { lang });
      assert.equal(r.code, 0, r.text);
      harmless(r.text, JSON.stringify(r.text));
      assert.match(r.text, /FORGED/u);
      assert.ok(r.text.includes(clean.replace('Page ', '')), `the other title is as it is: ${r.text}`);
    }
  });

  it('notes, names, places and recipients in any writing are shown as they are', LIMIT, async () => {
    const c = await samples.ocfl.c.copy();
    const capture = join(c.dir, samples.ocfl.folders[0]);
    // The case log itself joins umlauts made of two characters into one.
    const text = 'Übergabe Дело قضية 案件 👍🏽';
    for (const args of [['--action', 'note', '--note', text], ['--action', 'handed-over', '--to', text, '--location', text, '--actor', text]]) {
      const r = await said(['custody', capture, ...args]);
      assert.equal(r.code, 0, r.text);
    }
    for (const lang of LANGS) {
      const r = await said(['custody', capture, '--list'], { lang });
      assert.equal(r.text.split(text).length - 1, 4, r.text);
    }
  });
});

describe('an error no command expects', () => {
  it('ends the tool with a message that holds no control characters', { ...LIMIT, skip: NO_SUCH_NAMES === false ? NO_LOCKING : NO_SUCH_NAMES }, async () => {
    // Search terms cannot be saved in a folder nobody may write to. The
    // words of the system name the folder, and no command turns them into a
    // message of its own; the start of the tool prints them.
    const c = (await sampleCase('ocfl', false)).c;
    const dir = join(newPath('named'), NAME);
    cpSync(c.dir, dir, { recursive: true });
    chmodSync(dir, 0o500);
    try {
      const main = join(import.meta.dirname, '..', 'src', 'main.ts');
      const r = spawnSync(process.execPath, [main, 'case', 'selectors', dir, 'add', 'quay', '--lang', 'en'], { encoding: 'utf8', timeout: 120_000 });
      assert.equal(r.status, 1, `it ends with an error: ${r.stderr}`);
      assert.match(r.stderr, /EACCES/u);
      harmless(r.stderr, JSON.stringify(r.stderr));
      harmless(r.stdout, JSON.stringify(r.stdout));
      assert.ok(r.stderr.includes(NAME_SHOWN), r.stderr);
    } finally {
      chmodSync(dir, 0o700);
    }
  });
});

describe('a begun object whose identity is no UUID', () => {
  for (const [what, identity] of [['plain words', 'not-a-uuid'], ['control characters', `x${NAME}`]] as const) {
    it(`is a finding of the storage, never a begun capture: ${what}`, LIMIT, async () => {
      const c: TestCase = await (await sampleCase('ocfl', false)).c.copy();
      const root = join(c.dir, ocfl.OCFL_FOLDER);
      const id = `urn:uuid:${identity}`;
      await ocfl.addVersion(root, id, new Map([['folder/manifest.json', new TextEncoder().encode('{}')]]), new Date(), join(c.dir, ocfl.STAGING_FOLDER));
      const object = await ocfl.objectDir(root, id);
      await cutBack(object, 'hash old');
      const { code, event } = await checkEvent(c.dir);
      assert.deepEqual([code, event['ok']], [1, false]);
      assert.equal(Object.hasOwn(event, 'begunIn'), false, JSON.stringify(event['begunIn']));
      const found = (event['storage'] as { readonly problems: readonly string[] }).problems;
      assert.ok(found.some((p) => p.includes(id) || p.includes(basename(object))), `a finding of the storage: ${JSON.stringify(found)}`);
      for (const lang of LANGS) {
        const r = await said(['case', 'check', c.dir], { lang });
        assert.equal(r.code, 1, r.text);
        assert.doesNotMatch(r.text, PASSED);
        harmless(r.text, JSON.stringify(r.text));
        assert.doesNotMatch(r.text, /case add/u, 'no advice to add it');
      }
    });
  }
});
