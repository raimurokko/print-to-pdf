/**
 * What: Tests "case migrate" and "case encrypt" on a case that is already
 *   encrypted, whole, without its seal, without the field "encrypted" in
 *   case.json or without the encrypted files that tell it: both say that it
 *   is encrypted. Also "case migrate" on a case in the new storage that is
 *   marked as not complete: it names the marker.
 *   A case in the older layout still moves, marked or not, and the encrypted
 *   case still opens. A plain case with an entry of an encrypted one is
 *   refused, and the entry is named.
 * Why: An encrypted case has no readable log. Whoever is told that the log is
 *   missing puts an old backup over a whole case, or makes it anew. And whoever
 *   is told that an unfinished folder needs no move takes it for a finished
 *   one.
 * Security/quality: Each refusal must write nothing, neither into the case nor
 *   at the target. That the same calls work on the right kind of case is shown
 *   as well, so no refusal comes from a wrong call. Temporary folders and
 *   settings only, no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { cp } from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { type Lang, LANGS, PASSED, said, times } from './support/checksaid.ts';
import { saveCapture } from './support/keyshares.ts';
import { cases, changed, contents, failure, LAYOUTS, newPath, ocflCase, PP, reasonOf, removeAll, TestCase } from './support/signing.ts';

const { hasEncryptedFiles } = await import('../src/casecrypt.ts');
const { cliMessages } = await import('../src/messages.ts');
const { unpackSample } = await import('./support/casesample.ts');

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 180_000 } as const;
after(removeAll);

/** What "case migrate" says of an encrypted case, word for word. */
const NO_MOVE = {
  de: (dir: string) => `Diese Akte ist verschlüsselt. Sie braucht keinen Umzug. Es wurde nichts umgezogen: ${dir}`,
  en: (dir: string) => `This case is encrypted. It does not need to be moved. Nothing was moved: ${dir}`,
} as const;
/** What "case encrypt" says of it, word for word. */
const ENCRYPTED = {
  de: (dir: string) => `Diese Akte ist verschlüsselt. Dieser Schritt geht nur in einer geöffneten Kopie (case open) oder, wo vorgesehen, mit dem Schlüssel der Akte: ${dir}`,
  en: (dir: string) => `This case is encrypted. This step works only in an opened copy (case open) or, where provided, with the case's key: ${dir}`,
} as const;
/** The words for a log that is gone, for a case never made completely, and any advice to use a backup. */
const FALSE_ALARM = {
  de: /protokoll der akte fehlt|protokoll ist beschädigt|kein ereignis|sicherung|neu an\b/iu,
  en: /case log is missing|case log is damaged|no event|backup|anew/iu,
} as const;
/** What is said of a plain case with files of an encrypted one, up to their names, word for word. */
const MISMATCH = {
  de: 'case.json passt nicht zum Ordner: Er enthält Dateien einer verschlüsselten Akte. Jemand könnte case.json geändert haben. Nichts wurde geschrieben.',
  en: 'case.json does not match the folder: it holds files of an encrypted case. Someone may have changed case.json. Nothing was written.',
} as const;
const FOUND = { de: ' Gefunden: ', en: ' Found: ' } as const;
/** What "case note" and "case check" say of the same folder, word for word. */
const NOT_INTACT = { de: `Die Akte ist nicht unversehrt: ${MISMATCH.de}`, en: `The case is not intact: ${MISMATCH.en}` } as const;
/** The words for a case that is encrypted, with the advice to open it. */
const AS_ENCRYPTED = { de: /Akte ist verschlüsselt|case open/u, en: /case is encrypted|case open/u } as const;
/** What is said of a case that is in the new storage already. */
const ALREADY = { de: 'schon in der neuen Ablage', en: 'already in the new storage' } as const;

/** The files and folders that only an encrypted case has, and that tell it without case.json. */
const SIGNS = ['seal.jsonl', 'info.age', 'log.age', 'keys', 'recipients'] as const;

/** Whole encrypted cases by how they came to be, each with its passphrase. */
const locked = new Map<string, { readonly dir: string; readonly passphrase: string }>();
let capture = '';
before(async () => {
  capture = await saveCapture(newPath('captures'));
  const plain = await TestCase.make('ocfl', { lines: 2 });
  await ocflCase.importCapture(plain.dir, capture, { copied: true });
  const [fromInit, fromEncrypt] = [newPath('from-init'), newPath('from-encrypt')];
  for (const args of [['case', 'init', fromInit, '--passphrase', 'env:PP'], ['case', 'encrypt', plain.dir, fromEncrypt, '--passphrase', 'env:PP']]) {
    const made = await said(args, { env: plain.env });
    assert.equal(made.code, 0, made.text);
  }
  locked.set('made by "case init"', { dir: fromInit, passphrase: PP });
  locked.set('made by "case encrypt"', { dir: fromEncrypt, passphrase: PP });
  const old = await unpackSample('format1', newPath('sample'));
  locked.set('of the first format', { dir: old.dir, passphrase: old.keys.passphrase });
}, LIMIT);

/**
 * What: A copy of an encrypted case, with or without its file seal.jsonl.
 * Why: The seal is the plainest sign of such a case, but a copy that was
 *   stopped may lack it; the case is encrypted all the same.
 * Security/quality: Only the copy is changed.
 */
async function lockedCopy(from: string, seal: boolean): Promise<string> {
  const dir = newPath('locked');
  await cp((locked.get(from) as { dir: string }).dir, dir, { recursive: true });
  assert.equal(existsSync(join(dir, 'seal.jsonl')), true, 'there is a seal to begin with');
  if (!seal) rmSync(join(dir, 'seal.jsonl'));
  return dir;
}

/**
 * What: Runs a command that must be refused with exit code 2, once with a
 *   target that is not there and once with an empty folder, and gives what was
 *   said each time.
 * Why: Both kinds of target are allowed for a new case, and neither may be
 *   touched.
 * Security/quality: Compares the whole content of the case, and looks at the
 *   target and the folder of settings.
 */
async function refusals(dir: string, args: (target: string) => readonly string[], lang: Lang, env: NodeJS.ProcessEnv = {}): Promise<string[]> {
  const was = contents(dir);
  const [target, empty, settings] = [newPath('target'), newPath('empty'), newPath('settings')];
  mkdirSync(empty);
  const texts: string[] = [];
  for (const to of [target, empty]) {
    const r = await said(args(to), { lang, env: { ...env, PRINT_TO_PDF_CONFIG_DIR: settings } });
    assert.equal(r.code, 2, r.text);
    texts.push(r.text);
  }
  assert.deepEqual(changed(was, contents(dir)), [], 'the case is as before');
  assert.deepEqual([existsSync(target), readdirSync(empty), existsSync(settings)], [false, [], false], 'nothing is made anywhere');
  return texts;
}

describe('an encrypted case', () => {
  const KINDS = ['made by "case init"', 'made by "case encrypt"', 'of the first format'] as const;
  for (const kind of KINDS) for (const seal of [true, false]) {
    const what = `${kind}${seal ? '' : ', without seal.jsonl'}`;

    it(`is not moved, and "case migrate" says that it needs no move: ${what}`, LIMIT, async () => {
      const dir = await lockedCopy(kind, seal);
      for (const lang of LANGS) for (const passphrase of [[], ['--signing-passphrase', 'env:SP']]) {
        for (const text of await refusals(dir, (target) => ['case', 'migrate', dir, target, ...passphrase], lang)) {
          assert.equal(times(text, NO_MOVE[lang](dir)), 1, text);
          assert.doesNotMatch(text, FALSE_ALARM[lang]);
        }
      }
    });

    it(`is not encrypted again, and "case encrypt" says that it is encrypted: ${what}`, LIMIT, async () => {
      const dir = await lockedCopy(kind, seal);
      for (const lang of LANGS) {
        for (const text of await refusals(dir, (target) => ['case', 'encrypt', dir, target, '--passphrase', 'env:PP'], lang)) {
          assert.equal(times(text, ENCRYPTED[lang](dir)), 1, text);
          assert.doesNotMatch(text, FALSE_ALARM[lang]);
        }
      }
    });
  }

  for (const kind of KINDS) {
    it(`is still taken for one if case.json no longer says so, as the encrypted files are there: ${kind}`, LIMIT, async () => {
      const dir = await lockedCopy(kind, true);
      const file = join(dir, 'case.json');
      const { encrypted, ...rest } = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
      assert.notEqual(encrypted, undefined, 'the field is there to begin with');
      writeFileSync(file, `${JSON.stringify(rest, null, 2)}\n`);
      for (const lang of LANGS) {
        for (const [sub, options, want] of [['migrate', [], NO_MOVE], ['encrypt', ['--passphrase', 'env:PP'], ENCRYPTED]] as const) {
          for (const text of await refusals(dir, (target) => ['case', sub, dir, target, ...options], lang)) {
            assert.equal(times(text, want[lang](dir)), 1, text);
            assert.doesNotMatch(text, FALSE_ALARM[lang]);
          }
        }
      }
    });
  }

  for (const kind of KINDS) {
    it(`is still taken for one if the encrypted files are gone, as case.json says so: ${kind}`, LIMIT, async () => {
      const dir = await lockedCopy(kind, true);
      const there = SIGNS.filter((name) => existsSync(join(dir, name)));
      assert.ok(there.length > 1, `there are encrypted files to begin with: ${there.join(', ')}`);
      for (const name of there) rmSync(join(dir, name), { recursive: true });
      assert.equal(await hasEncryptedFiles(dir), false, 'no file tells it any more');
      for (const lang of LANGS) {
        for (const [sub, options, want] of [['migrate', [], NO_MOVE], ['encrypt', ['--passphrase', 'env:PP'], ENCRYPTED]] as const) {
          for (const text of await refusals(dir, (target) => ['case', sub, dir, target, ...options], lang)) {
            assert.equal(times(text, want[lang](dir)), 1, text);
            assert.doesNotMatch(text, FALSE_ALARM[lang]);
          }
        }
      }
    });
  }

  it('is named as encrypted in the JSON output, too', LIMIT, async () => {
    const dir = await lockedCopy(KINDS[0], true);
    for (const [sub, options, want] of [['migrate', [], NO_MOVE], ['encrypt', ['--passphrase', 'env:PP'], ENCRYPTED]] as const) {
      const r = await said(['case', sub, dir, newPath('target'), ...options], { json: true });
      assert.equal(r.code, 2, r.text);
      const errors = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { event?: string; message?: string }).filter((e) => e.event === 'error');
      assert.deepEqual(errors.map((e) => e.message), [want.en(dir)], r.text);
    }
  });

  for (const kind of KINDS) {
    it(`passes its check and still opens: ${kind}`, LIMIT, async () => {
      const [dir, opened] = [await lockedCopy(kind, true), newPath('opened')];
      const env = { PP: (locked.get(kind) as { passphrase: string }).passphrase };
      const check = await said(['case', 'check', dir]);
      assert.equal(check.code, 0, check.text);
      const r = await said(['case', 'open', dir, opened, '--passphrase', 'env:PP'], { env });
      assert.equal(r.code, 0, r.text);
      const copy = await said(['case', 'check', opened]);
      assert.equal(copy.code, 0, copy.text);
      assert.match(copy.text, PASSED);
    });
  }
});

describe('a case in the older layout', () => {
  for (const signed of [false, true]) {
    it(`still moves, and can still be encrypted (${signed ? 'signed' : 'never signed'})`, LIMIT, async () => {
      const older = await TestCase.make('folder', { signed, lines: 2 });
      await cases.addToCase(older.dir, capture);
      for (const args of [['migrate', ...(signed ? ['--signing-passphrase', 'env:SP'] : [])], ['encrypt', '--passphrase', 'env:PP']]) {
        const [sub, ...options] = args as [string, ...string[]];
        // After a move the device no longer takes the older case for the current one.
        const [c, target] = [await older.copy(), newPath(sub)];
        const r = await said(['case', sub, c.dir, target, ...options], { env: c.env });
        assert.equal(r.code, 0, r.text);
        const check = await said(['case', 'check', target], { env: c.env });
        assert.equal(check.code, 0, check.text);
      }
    });
  }
});

/** "case migrate" and "case encrypt" with a target, as they are given for a plain case. */
const COPYING = [['migrate', []], ['encrypt', ['--passphrase', 'env:PP']]] as const;

/** The messages of the error events in JSON output (test helper). */
const errorsOf = (out: string): unknown[] => out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { event?: string; message?: string }).filter((e) => e.event === 'error').map((e) => e.message);

/**
 * What: Shows that both commands refuse a plain case because of these entries,
 *   in both languages and as JSON, and write nothing.
 * Why: The names are all the user has to find what was put there.
 * Security/quality: Several names may come in any order, but each once and
 *   nothing else.
 */
async function refusedFor(c: TestCase, names: readonly string[]): Promise<void> {
  for (const [sub, options] of COPYING) for (const lang of LANGS) {
    const start = `${MISMATCH[lang]}${FOUND[lang]}`;
    for (const text of await refusals(c.dir, (target) => ['case', sub, c.dir, target, ...options], lang, { ...c.env })) {
      assert.equal(times(text, start), 1, text);
      const line = text.split('\n').find((l) => l.includes(start)) as string;
      assert.deepEqual(line.slice(line.indexOf(start) + start.length).split(', ').sort(), [...names].sort(), line);
      assert.doesNotMatch(text, AS_ENCRYPTED[lang]);
      assert.doesNotMatch(text, FALSE_ALARM[lang]);
      assert.equal(times(text, ALREADY[lang]), 0, text);
    }
    const target = newPath('target');
    const r = await said(['case', sub, c.dir, target, ...options], { lang, env: c.env, json: true });
    assert.deepEqual([r.code, existsSync(target)], [2, false], r.text);
    const [message, ...more] = errorsOf(r.out) as string[];
    assert.deepEqual([more.length, message?.startsWith(start), message?.slice(start.length).split(', ').sort()], [0, true, [...names].sort()], r.text);
  }
}

/**
 * What: Shows that both commands do their work on this case; only a case that
 *   is in the new storage already needs no move, and is told so.
 * Why: Taking out the entry has to be enough.
 * Security/quality: What was made must pass its check. A copy for each
 *   command, as a move changes what the device remembers.
 */
async function worksAgain(from: TestCase): Promise<void> {
  for (const [sub, options] of COPYING) {
    const [c, target] = [await from.copy(), newPath(sub)];
    const r = await said(['case', sub, c.dir, target, ...options], { env: c.env });
    if (sub === 'migrate' && c.layout === 'ocfl') {
      assert.deepEqual([r.code, times(r.text, ALREADY.en), existsSync(target)], [2, 1, false], r.text);
      continue;
    }
    assert.equal(r.code, 0, r.text);
    const check = await said(['case', 'check', target], { env: c.env });
    assert.equal(check.code, 0, check.text);
  }
}

/** Puts an entry of an encrypted case into a plain one: folders with a file in them, the rest as files (test helper). */
function putSign(c: TestCase, name: string): void {
  if (['keys', 'recipients'].includes(name.toLowerCase())) {
    mkdirSync(c.path(name));
    writeFileSync(join(c.path(name), 'old.txt'), 'put here by someone else');
  } else writeFileSync(c.path(name), 'put here by someone else');
}

describe('a plain case with an entry that only an encrypted case has', () => {
  for (const layout of LAYOUTS) {
    for (const name of SIGNS) {
      it(`is neither moved nor encrypted, and the entry is named; without it the command works: ${name} (${layout})`, LIMIT, async () => {
        const c = await TestCase.make(layout, { lines: 2 });
        putSign(c, name);
        await refusedFor(c, [name]);
        rmSync(c.path(name), { recursive: true });
        await worksAgain(c);
      });
    }

    it(`has all such entries named (${layout})`, LIMIT, async () => {
      const c = await TestCase.make(layout, { lines: 2 });
      for (const name of SIGNS) putSign(c, name);
      await refusedFor(c, SIGNS);
    });

    it(`has the entry named as it is written on the drive (${layout})`, LIMIT, async (t) => {
      const c = await TestCase.make(layout, { lines: 2 });
      putSign(c, 'Keys');
      if (!existsSync(c.path('keys'))) return t.skip('this drive tells upper case from lower case');
      await refusedFor(c, ['Keys']);
      rmSync(c.path('Keys'), { recursive: true });
      await worksAgain(c);
    });

    it(`is refused by "case note" and "case check" as before (${layout})`, LIMIT, async () => {
      const c = await TestCase.make(layout, { lines: 2 });
      putSign(c, 'keys');
      const was = contents(c.dir);
      for (const lang of LANGS) for (const args of [['note', c.dir, '--note', 'one more line'], ['check', c.dir]]) {
        const r = await said(['case', ...args], { lang, env: c.env });
        assert.equal(r.code, 2, r.text);
        assert.deepEqual(r.text.split('\n').filter((l) => l.includes(MISMATCH[lang])), [NOT_INTACT[lang]], r.text);
      }
      assert.deepEqual(changed(was, contents(c.dir)), [], 'nothing is written');
    });

    it(`is still taken for encrypted if case.json says so (${layout})`, LIMIT, async () => {
      const c = await TestCase.make(layout, { lines: 2 });
      putSign(c, 'keys');
      c.json = new TextEncoder().encode(`${JSON.stringify({ ...(JSON.parse(new TextDecoder().decode(c.json)) as object), encrypted: {} }, null, 2)}\n`);
      for (const lang of LANGS) for (const [sub, options] of COPYING) {
        for (const text of await refusals(c.dir, (target) => ['case', sub, c.dir, target, ...options], lang, { ...c.env })) {
          assert.deepEqual([times(text, (sub === 'migrate' ? NO_MOVE : ENCRYPTED)[lang](c.dir)), times(text, MISMATCH[lang])], [1, 0], text);
        }
      }
    });
  }
});

describe('"case migrate" of a case in the older layout that is marked as not complete', () => {
  for (const signed of [false, true]) {
    it(`moves it, as the marker means nothing there (${signed ? 'signed' : 'never signed'})`, LIMIT, async () => {
      const older = await TestCase.make('folder', { signed, lines: 2 });
      await cases.addToCase(older.dir, capture);
      writeFileSync(older.path('.incomplete'), '');
      for (const lang of LANGS) {
        const [c, target] = [await older.copy(), newPath('moved')];
        const was = contents(c.dir);
        const r = await said(['case', 'migrate', c.dir, target, ...(signed ? ['--signing-passphrase', 'env:SP'] : [])], { lang, env: c.env });
        assert.equal(r.code, 0, r.text);
        assert.equal(times(r.text, cliMessages(lang).caseProblem('incomplete', c.dir)), 0, r.text);
        assert.deepEqual(changed(was, contents(c.dir)), [], 'the older case is as before');
        assert.equal(existsSync(join(target, '.incomplete')), false, 'the new case is complete');
        const check = await said(['case', 'check', target], { lang, env: c.env });
        assert.equal(check.code, 0, check.text);
        assert.match(check.text, PASSED);
      }
    });
  }
});

describe('"case migrate" of a case in the new storage that is marked as not complete', () => {
  for (const signed of [false, true]) {
    it(`names the marker and does not say that no move is needed (${signed ? 'signed' : 'never signed'})`, LIMIT, async () => {
      const c = await TestCase.make('ocfl', { signed, lines: 2 });
      writeFileSync(c.path('.incomplete'), '');
      for (const lang of LANGS) {
        for (const text of await refusals(c.dir, (target) => ['case', 'migrate', c.dir, target, '--signing-passphrase', 'env:SP'], lang, { ...c.env })) {
          assert.equal(times(text, cliMessages(lang).caseProblem('incomplete', c.dir)), 1, text);
          assert.equal(times(text, ALREADY[lang]), 0, text);
        }
      }
      assert.equal(reasonOf(await failure(ocflCase.importLegacyCase(c.dir, newPath('moved'), { env: c.env }), 'the move')), 'incomplete');
      assert.equal(readFileSync(c.path('.incomplete'), 'utf8'), '', 'the marker stays');
      // Without the marker the same call says that no move is needed.
      rmSync(c.path('.incomplete'));
      const [text] = await refusals(c.dir, (target) => ['case', 'migrate', c.dir, target], 'en', { ...c.env });
      assert.equal(times(text as string, ALREADY.en), 1, text);
    });
  }
});
