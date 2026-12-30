/**
 * What: Tests what "case check" tells the user, and writes as JSON, about
 *   things that are no error of the evidence, or that need an advice: a
 *   signing key file that is gone or damaged, a step that was cut short, and
 *   key shares that lie in the case. For unencrypted cases, and for key
 *   shares in encrypted ones, too. Also files in the folder of the sealed key
 *   shares that the seal does not name.
 * Why: The check may find all this and still keep it to itself. Then nobody
 *   gets the key file from a backup in time, writes an event twice, or passes
 *   on a case together with the means to open it.
 * Security/quality: Each advice is followed as it is written, and must lead
 *   to a whole case. Names and kinds of events made by someone else must not
 *   reach the terminal as they are, and no value of a key share may be in any
 *   output (see support/checksaid.ts). No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { cp } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { ocflObjectPath } from '@print-to-pdf/core';
import { advice, asJson, assertPlain, checkEvent, type Lang, LANGS, PASSED, said } from './support/checksaid.ts';
import { cutBack } from './support/cutshort.ts';
import { NOTHING, ordered, rememberShare, saveCapture, search, share, type ShareSearch, textOf } from './support/keyshares.ts';
import { caseOps, contents, KEY_FILE, LAYOUTS, newPath, NO_LOCKING, ocfl, ocflCase, PP, removeAll, sha, TestCase } from './support/signing.ts';

const { addCustodyEvent } = await import('../src/custody.ts');
const { checkSeal } = await import('../src/casecrypt.ts');
const { cliMessages } = await import('../src/messages.ts');
const { generateHybridIdentity, identityToRecipient } = await import('age-encryption');
const { unpackSample } = await import('./support/casesample.ts');

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 180_000 } as const;
const NO_SUCH_NAMES = process.platform === 'win32' ? 'no such names on Windows' : false;

after(removeAll);

/** What the check of a case found, as far as these tests ask (test helper). */
type Found = Awaited<ReturnType<typeof caseOps.checkAnyCase>>;

/**
 * What: Runs the check as JSON and wants the given fields to be exactly what
 *   the check found; gives the event.
 * Why: Programs must learn the same as the function behind the command.
 * Security/quality: A field the check does not have must be missing, not
 *   only empty.
 */
async function sameInJson(dir: string, code: number, fields: ReadonlyArray<'signingKeyFile' | 'begunStep' | 'begunIn' | 'keyShares'>, env: NodeJS.ProcessEnv = {}): Promise<Found> {
  const found = await caseOps.checkAnyCase(dir);
  const r = await checkEvent(dir, { env });
  assert.equal(r.code, code);
  for (const f of fields) {
    assert.deepEqual(r.event[f], asJson(found[f]), `${f} in the JSON output`);
    assert.equal(Object.hasOwn(r.event, f), found[f] !== undefined, `${f} is there only if there is something to say`);
  }
  return found;
}

// ---------------------------------------------------------------------------
// The file with the signing key
// ---------------------------------------------------------------------------

/** What is said if nothing else was found. The English words beyond the first ones are not fixed. */
const KEY_TEXT = 'Die Akte ist unverändert, aber der Signaturschlüssel fehlt oder ist beschädigt. Neue Signaturen sind damit nicht möglich. Holen Sie `casekey/signing.age` aus einer Sicherung.';
/** A file that may be whole, but cannot be read, needs another advice; without the first words if there is another finding. */
const UNREADABLE_REST = 'Schlüsseldatei `casekey/signing.age` ist nicht lesbar. Neue Signaturen sind damit nicht möglich. Prüfen Sie die Leserechte, oder holen Sie die Datei aus einer Sicherung.';
const UNREADABLE_TEXT = `Die Akte ist unverändert, aber die ${UNREADABLE_REST}`;
const LOST_WORDS = 'fehlt oder ist beschädigt';
const UNREADABLE_WORDS = 'Schlüsseldatei `casekey/signing.age` ist nicht lesbar';
const UNCHANGED = { de: 'Die Akte ist unverändert', en: 'The case is unchanged' } as const;

const KEY_STATES: ReadonlyArray<readonly [state: string, spoil: (path: string) => void, skip: string | false]> = [
  ['missing', (path) => rmSync(path), false],
  ['damaged', (path) => writeFileSync(path, readFileSync(path).subarray(0, 40)), false],
  ['unreadable', (path) => chmodSync(path, 0), NO_LOCKING],
];

for (const layout of LAYOUTS) {
  describe(`the words about the file with the signing key (${layout})`, () => {
    for (const [state, spoil, skip] of KEY_STATES) {
      it(`are said, and the case still passes: ${state}`, { ...LIMIT, skip }, async () => {
        const c = await TestCase.make(layout, { signed: true });
        spoil(c.path(KEY_FILE));
        const found = await sameInJson(c.dir, 0, ['signingKeyFile']);
        assert.deepEqual([found.ok, found.signingKeyFile], [true, state]);
        for (const lang of LANGS) {
          const r = await said(['case', 'check', c.dir], { lang });
          assert.equal(r.code, 0, r.text);
          assert.match(r.text, PASSED);
          if (lang === 'de') {
            const [own, other] = state === 'unreadable' ? [UNREADABLE_TEXT, LOST_WORDS] : [KEY_TEXT, UNREADABLE_WORDS];
            assert.deepEqual([advice(r.text, own).length, advice(r.text, other).length], [1, 0], r.text);
          }
          assert.equal(advice(r.text, UNCHANGED[lang]).length, 1, r.text);
          // A file that cannot be read is also named as not searched for key shares.
          assert.ok(advice(r.text, KEY_FILE).length >= 1, r.text);
        }
      });

      it(`do not call the case unchanged if there is another finding: ${state}`, { ...LIMIT, skip }, async () => {
        // An error of the case itself, and one that only this device sees.
        const edited = await TestCase.make(layout, { signed: true });
        const info = JSON.parse(Buffer.from(edited.json).toString()) as object;
        edited.json = new TextEncoder().encode(`${JSON.stringify({ ...info, title: 'Another title' }, null, 2)}\n`);
        const behind = await TestCase.make(layout, { signed: true });
        const fingerprint = (await behind.check()).signatures?.fingerprint as string;
        await behind.remember({ fingerprint, seq: 99, lineSha256: sha('a later line'), verified: true });
        for (const c of [edited, behind]) {
          assert.equal((await said(['case', 'check', c.dir], { env: c.env })).code, 1, 'it fails for the other finding alone');
          spoil(c.path(KEY_FILE));
          assert.equal((await sameInJson(c.dir, 1, ['signingKeyFile'], c.env)).signingKeyFile, state);
          for (const lang of LANGS) {
            const r = await said(['case', 'check', c.dir], { lang, env: c.env });
            assert.equal(r.code, 1, r.text);
            assert.ok(advice(r.text, KEY_FILE).length >= 1, `the file is still named: ${r.text}`);
            assert.equal(advice(r.text, UNCHANGED[lang]).length, 0, r.text);
            if (lang === 'de' && state === 'unreadable') assert.deepEqual([advice(r.text, `Die ${UNREADABLE_REST}`).length, advice(r.text, LOST_WORDS).length], [1, 0], r.text);
          }
        }
      });
    }

    it('are not said for a signed case that is whole, nor for one that was never signed', LIMIT, async () => {
      for (const signed of [true, false]) await silent(await TestCase.make(layout, { signed }));
    });
  });
}

/** Shows that nothing is said about a signing key file (test helper). */
async function silent(c: TestCase): Promise<void> {
  assert.equal((await sameInJson(c.dir, 0, ['signingKeyFile'])).signingKeyFile, undefined);
  for (const lang of LANGS) {
    const { text } = await said(['case', 'check', c.dir], { lang });
    assert.deepEqual([advice(text, KEY_FILE), advice(text, UNCHANGED[lang])], [[], []], text);
  }
}

describe('the words about the file with the signing key in a copy made by "case open"', () => {
  it('are not said, as such a copy has none', LIMIT, async () => {
    const c = await TestCase.make('ocfl', { signed: true });
    const locked = newPath('locked');
    const made = await said(['case', 'encrypt', c.dir, locked, '--passphrase', 'env:PP'], { env: c.env });
    assert.equal(made.code, 0, made.text);
    const opened = new TestCase('ocfl');
    const r = await said(['case', 'open', locked, opened.dir, '--passphrase', 'env:PP'], { env: c.env });
    assert.equal(r.code, 0, r.text);
    assert.equal(opened.hasKeyFile, false);
    await silent(opened);
  });
});

// ---------------------------------------------------------------------------
// A step that was cut short
// ---------------------------------------------------------------------------

/** What each advice begins with: the lock of the run that ended still counts for a minute. */
const WAIT = { de: 'Warten Sie eine Minute. ', en: 'Wait one minute first. ' } as const;
const LOG_LINE = {
  de: (n: number) => `Ein Schritt wurde beim Speichern abgebrochen. Ereignis ${n} (KIND) ist schon gespeichert. Wiederholen Sie diesen Befehl nicht, sonst steht das Ereignis doppelt im Protokoll. Der nächste Befehl, der ins Protokoll der Akte schreibt, schließt den Schritt ab.`,
  en: (n: number) => `A step was interrupted while saving. Event ${n} (KIND) is already saved. Do not run that command again, or the event will be in the log twice. The next command that writes to the case log completes the step.`,
} as const;
const CHAIN_LINE = {
  de: (n: number) => `Zeile ${n} der Verwahrkette (KIND) ist schon gespeichert. Wiederholen Sie diesen Befehl nicht.`,
  en: (n: number) => `Line ${n} of the chain of custody (KIND) is already saved. Do not run that command again.`,
} as const;
/** A capture in the storage that the case log does not name: the first cause, and what to do then. */
const NEW_CAPTURE = {
  de: 'Ein Beleg ist gespeichert, steht aber nicht im Protokoll. Entweder wurde die Aufnahme abgebrochen: Dann wiederholen Sie `case add` nur mit diesem Beleg.',
  en: 'A capture is saved, but it is not in the case log. Either adding it was interrupted: then run `case add` again with this capture only.',
} as const;
/** The other cause, which looks the same. */
const OLDER_LOG = {
  de: 'Oder das Protokoll ist älter als der Beleg: Dann holen Sie die Akte aus einer Sicherung, sonst fehlen Ereignisse.',
  en: 'Or the case log is older than the capture: then restore the case from a backup, or events will be missing.',
} as const;
/** A step that is not whole, as a file of it is missing. */
const DAMAGED_STEP = {
  de: (path: string) => `Ein Schritt ist in der Akte nur teilweise gespeichert, oder er wurde verändert. Er lässt sich nicht fertigstellen. Holen Sie die Akte aus einer Sicherung. Legen Sie den beschädigten Akten-Ordner vorher beiseite, und kopieren Sie die Sicherung nicht darüber. Betroffen: ${path} (fehlt)`,
  en: (path: string) => `A step is only partly saved in the case, or it was changed. It cannot be completed. Restore the case from a backup. Put the damaged case folder aside first, and do not copy the backup over it. Affected: ${path} (missing)`,
} as const;
const STORED = {
  de: (path: string) => ` Haben Sie den Beleg-Ordner nicht mehr, geben Sie den Ordner aus der Ablage an: ${path}.`,
  en: (path: string) => ` If you no longer have the capture folder, use the folder in the storage: ${path}.`,
} as const;
const EMPTY = {
  de: (path: string) => `Das Hinzufügen eines Belegs wurde abgebrochen, bevor etwas gespeichert war. Wiederholen Sie \`case add\` nur mit diesem Beleg. Haben Sie ihn nicht mehr, können Sie diesen leeren Ordner löschen: ${path}.`,
  en: (path: string) => `Adding a capture was interrupted before anything was saved. Run \`case add\` again with this capture only. If you no longer have it, you can delete this empty folder: ${path}.`,
} as const;

/** The word stems for each kind of event; the words themselves are not fixed. */
const KINDS: Readonly<Record<string, Readonly<Record<Lang, RegExp>>>> = {
  note: { de: /notiz/iu, en: /note/iu },
  'handed-over': { de: /berg[ae]b/iu, en: /hand/iu },
  received: { de: /empf/iu, en: /recei/iu },
  'role-assigned': { de: /rolle/iu, en: /role/iu },
  'role-revoked': { de: /rolle/iu, en: /role/iu },
  removed: { de: /aus(?:ge)?trag/iu, en: /remov/iu },
  added: { de: /beleg|aufge?n/iu, en: /add|taken in/iu },
  'redacted-copy': { de: /kopie|geschwärzt/iu, en: /cop/iu },
};

/** Shows that a word for a kind is one for people, in the right language (test helper). */
function assertKind(word: string | undefined, action: string, lang: Lang): void {
  assert.match(word ?? '', KINDS[action]?.[lang] ?? /./u, `${lang}: ${action}`);
  // Some English words are the same as the key; a key with a hyphen is none.
  if (lang === 'de' || action.includes('-')) assert.notEqual(word, action);
  assert.doesNotMatch(word ?? '', /handed-over|role-|redacted-copy/u);
}

/** An encrypted case with key shares sealed to their holders in "shares/", and a plain one of them outside (test helper). */
interface Locked {
  readonly dir: string;
  readonly plainShare: string;
  readonly passphrase: string;
}

/** The encrypted cases, made or unpacked once, by format. */
const locked = new Map<string, Locked>();

let captures: string[] = [];
let whole: TestCase;
before(async () => {
  captures = await Promise.all([1, 2, 3].map((n) => saveCapture(newPath('captures'), n)));
  whole = await TestCase.make('ocfl');
  for (const capture of captures.slice(0, 2)) await ocflCase.importCapture(whole.dir, capture, { copied: true });
  const [dir, out] = [newPath('locked'), newPath('handed-out')];
  const holder = await identityToRecipient(await generateHybridIdentity());
  await works('case', 'encrypt', whole.dir, dir, '--passphrase', 'env:PP', '--shares', '2', '--holder', holder, '--plain-shares', '1', '--shares-out', out);
  const [name] = readdirSync(out);
  locked.set('format 2', { dir, plainShare: rememberShare(readFileSync(join(out, name as string), 'utf8')), passphrase: PP });
  // The first format gave no plain ones; an invented one names the case.
  const old = await unpackSample('format1', newPath('sample'));
  const { caseId } = JSON.parse(readFileSync(join(old.dir, 'case.json'), 'utf8')) as { caseId: string };
  locked.set('format 1', { dir: old.dir, plainShare: textOf(share({ caseId }, 1)), passphrase: old.keys.passphrase });
}, LIMIT);

/** The folder of a capture's object in a case, and the capture's identifier (test helper). */
async function objectOf(c: TestCase, capture: string): Promise<{ captureId: string; folder: string }> {
  const { captureId } = JSON.parse(readFileSync(join(capture, 'manifest.json'), 'utf8')) as { captureId: string };
  return { captureId, folder: join(c.dir, ocfl.OCFL_FOLDER, ...(await ocflObjectPath(`urn:uuid:${captureId}`)).split('/')) };
}

/** Runs a command that must succeed (test helper). */
async function works(...args: string[]): Promise<void> {
  const r = await said(args);
  assert.equal(r.code, 0, `${args.join(' ')}\n${r.text}`);
}

/**
 * What: Checks a case with a step cut short: it fails, the JSON output says
 *   the same as the check, and in both languages the advice is there once.
 *   Gives what was found.
 * Why: Every kind of stop is asked for in the same way.
 * Security/quality: "never" are texts that would be the wrong advice.
 */
async function advised(c: TestCase, want: (lang: Lang, found: Found) => { readonly text: string; readonly action?: string; readonly also?: string; readonly never?: readonly string[] }): Promise<Found> {
  const before = contents(c.dir);
  const found = await sameInJson(c.dir, 1, ['begunStep', 'begunIn']);
  assert.deepEqual([found.ok, found.begunStep, found.begunIn?.length], [false, true, 1]);
  for (const lang of LANGS) {
    const { text, action, also, never = [] } = want(lang, found);
    const r = await said(['case', 'check', c.dir], { lang });
    assert.equal(r.code, 1, r.text);
    assert.doesNotMatch(r.text, PASSED);
    const kinds = advice(r.text, WAIT[lang] + text);
    assert.equal(kinds.length, 1, `the advice is there once: ${r.text}`);
    if (action !== undefined) assertKind(kinds[0], action, lang);
    if (also !== undefined) assert.equal(advice(r.text, also).length, 1, `${also}: ${r.text}`);
    for (const x of never) assert.equal(advice(r.text, x).length, 0, `${x}: ${r.text}`);
  }
  assert.deepEqual(contents(c.dir), before, 'the check only reads');
  return found;
}

const STOPS = ['inventory and hash old', 'hash old'] as const;

/** Steps that write one event into the case log, each after what it needs (test helper). */
const LOG_STEPS: Readonly<Record<string, ReadonlyArray<(dir: string) => string[]>>> = {
  note: [(d) => ['case', 'note', d, '--note', 'cut short']],
  'handed-over': [(d) => ['case', 'hand-over', d, '--to', 'Court']],
  received: [(d) => ['case', 'hand-over', d, '--to', 'Court'], (d) => ['case', 'receive', d]],
  'role-assigned': [(d) => ['case', 'role', d, '--actor', 'Kim', '--role', 'examiner']],
  'role-revoked': [(d) => ['case', 'role', d, '--actor', 'Kim', '--role', 'examiner'], (d) => ['case', 'role', d, '--actor', 'Kim', '--role', 'examiner', '--revoke']],
  removed: [(d) => ['case', 'remove', d, basename(captures[1] as string)]],
};

describe('the advice after a step was cut short', () => {
  for (const [action, steps] of Object.entries(LOG_STEPS)) {
    it(`names the event in the case log and its kind; the next command that writes completes it: ${action}`, LIMIT, async () => {
      for (const stop of STOPS) {
        const c = await whole.copy();
        for (const step of steps) await works(...step(c.dir));
        const { lines } = await c.state();
        await cutBack(await c.logObject(), stop);
        const found = await advised(c, (lang) => ({ text: LOG_LINE[lang](lines.length), action, never: [NEW_CAPTURE[lang]] }));
        assert.deepEqual(found.begunIn, [{ part: 'log', seq: lines.length, action }]);
        await works('case', 'note', c.dir, '--note', 'afterwards');
        await works('case', 'check', c.dir);
        const now = (await c.state()).lines;
        assert.deepEqual([now.length, now.slice(0, lines.length)], [lines.length + 1, lines], 'the event is there once');
      }
    });
  }

  for (const [action, input] of Object.entries({ note: { action: 'note', note: 'cut short' }, 'handed-over': { action: 'handed-over', target: 'Court' }, 'redacted-copy': { action: 'redacted-copy' } } as const)) {
    it(`names the line of the chain of custody and its kind; the next command that writes completes it: ${action}`, LIMIT, async () => {
      for (const stop of STOPS) {
        const c = await whole.copy();
        const { captureId, folder } = await objectOf(c, captures[0] as string);
        await addCustodyEvent(join(c.dir, basename(captures[0] as string)), input);
        const chain = async (): Promise<readonly string[]> => (await ocflCase.readOcflCase(c.dir)).store.chain(captureId);
        const lines = await chain();
        await cutBack(folder, stop);
        const found = await advised(c, (lang) => ({ text: CHAIN_LINE[lang](lines.length), action, never: [NEW_CAPTURE[lang]] }));
        assert.deepEqual(found.begunIn, [{ part: 'custody', captureId, seq: lines.length, action }]);
        await works('case', 'note', c.dir, '--note', 'afterwards');
        await works('case', 'check', c.dir);
        assert.deepEqual(await chain(), lines, 'the line is there once');
      }
    });
  }

  /** A case whose storage holds the third capture, but whose log does not name it; "stop" cuts its version back, too (test helper). */
  async function savedOnly(stop?: (typeof STOPS)[number]): Promise<{ c: TestCase; folder: string }> {
    const [c, full] = [await whole.copy(), await whole.copy()];
    await ocflCase.importCapture(full.dir, captures[2] as string, { copied: true });
    const [from, { folder }] = [await objectOf(full, captures[2] as string), await objectOf(c, captures[2] as string)];
    await cp(from.folder, folder, { recursive: true });
    if (stop !== undefined) await cutBack(folder, stop);
    return { c, folder };
  }

  for (const stop of [...STOPS, undefined]) {
    it(`is to add the capture again, or its folder in the storage, and both work (${stop === undefined ? 'only the event is missing' : `a new capture, ${stop}`})`, LIMIT, async () => {
      const { c } = await savedOnly(stop);
      const pathIn = (found: Found): string => {
        const part = found.begunIn?.[0];
        assert.ok(part?.part === 'capture' && part.stored !== undefined, 'the check knows the folder');
        return part.stored;
      };
      const found = await advised(c, (lang, f) => ({ text: NEW_CAPTURE[lang] + STORED[lang](pathIn(f)), also: OLDER_LOG[lang] }));
      const other = await c.copy();
      const inOther = pathIn(await other.check() as Found);
      for (const [at, capture] of [[c, captures[2] as string], [other, inOther]] as const) {
        await works('case', 'add', at.dir, capture);
        await works('case', 'check', at.dir);
        const { captureId } = await objectOf(at, captures[2] as string);
        assert.equal((await at.state()).events.filter((e) => e.captureId === captureId).length, 1, 'taken in once');
      }
      assert.equal(basename(pathIn(found)), basename(captures[2] as string));
    });
  }

  it('is only to restore the case if the capture in the storage is not whole', LIMIT, async () => {
    const { c, folder } = await savedOnly('hash old');
    rmSync(join(folder, 'v1', 'content', basename(captures[2] as string), 'manifest.json'));
    const { code, event } = await checkEvent(c.dir);
    const damaged = event['damagedStep'] as readonly string[] | undefined;
    assert.deepEqual([code, Object.hasOwn(event, 'begunIn'), damaged?.length], [1, false, 1], JSON.stringify(event));
    // For programs the words stay English: the path and what is wrong with it.
    const path = /^(.*manifest\.json): missing$/u.exec(damaged?.[0] as string)?.[1];
    assert.ok(path !== undefined, damaged?.[0]);
    for (const lang of LANGS) {
      const r = await said(['case', 'check', c.dir], { lang });
      assert.equal(r.code, 1, r.text);
      assert.equal(advice(r.text, DAMAGED_STEP[lang](path)).length, 1, r.text);
      for (const x of [NEW_CAPTURE[lang], OLDER_LOG[lang], STORED[lang]('').slice(0, -1), 'case add']) assert.equal(advice(r.text, x).length, 0, `${x}: ${r.text}`);
    }
  });

  it('is to add the capture again or to delete the empty folder, and both work', LIMIT, async () => {
    const c = await whole.copy();
    mkdirSync((await objectOf(c, captures[2] as string)).folder, { recursive: true });
    const pathIn = (found: Found): string => {
      const part = found.begunIn?.[0];
      assert.ok(part?.part === 'capture' && part.empty !== undefined, 'the check knows the folder');
      return part.empty;
    };
    await advised(c, (lang, f) => ({ text: EMPTY[lang](pathIn(f)), never: [NEW_CAPTURE[lang]] }));
    const other = await c.copy();
    rmSync(pathIn(await other.check() as Found), { recursive: true });
    await works('case', 'check', other.dir);
    await works('case', 'add', c.dir, captures[2] as string);
    await works('case', 'check', c.dir);
  });

  it('is not given for a case without such a step', LIMIT, async () => {
    const found = await sameInJson(whole.dir, 0, ['begunStep', 'begunIn']);
    assert.deepEqual([found.begunStep, found.begunIn], [undefined, undefined]);
    for (const lang of LANGS) assert.equal(advice((await said(['case', 'check', whole.dir], { lang })).text, WAIT[lang].trim()).length, 0);
  });

  it('does not pass on a kind of event the tool does not know as it is, nor a missing one', LIMIT, async () => {
    // What someone else could put there: a line of its own making.
    // Some of it looks harmless, or is a word that every object knows.
    const UNKNOWN = { de: 'unbekannte Art', en: 'unknown type' } as const;
    for (const action of ['no\u001b[2J\u0007te\u202e', 'Zauberei', 'constructor', undefined]) {
      const c = await whole.copy();
      const { store, lines } = await ocflCase.readOcflCase(c.dir);
      const line = new TextEncoder().encode(`${JSON.stringify(action === undefined ? {} : { action })}\n`);
      await ocfl.addVersion(store.root, `urn:uuid:${store.info.logObject}`, new Map([[`log/${lines.length + 1}.jsonl`, line]]), new Date(), join(c.dir, ocfl.STAGING_FOLDER));
      await cutBack(await c.logObject(), 'inventory and hash old');
      const found = await sameInJson(c.dir, 1, ['begunStep', 'begunIn']);
      assert.deepEqual(found.begunIn, [{ part: 'log', seq: lines.length + 1, ...(action === undefined ? {} : { action }) }]);
      for (const lang of LANGS) {
        const { text } = await said(['case', 'check', c.dir], { lang });
        assert.deepEqual(advice(text, WAIT[lang] + LOG_LINE[lang](lines.length + 1)), [UNKNOWN[lang]], `there is one advice, and it calls the kind unknown: ${text}`);
        if (action !== undefined) assert.ok(!text.includes(action), `the word of the line is not shown: ${text}`);
        assertPlain(text, `${lang}: no control character of the line is in the output`);
        assert.doesNotMatch(text, /undefined|\[object/u);
      }
    }
  });
});

// ---------------------------------------------------------------------------
// Key shares in the case
// ---------------------------------------------------------------------------

/** Writes a file, with the folders above it (test helper). */
function put(dir: string, name: string, text: string): void {
  mkdirSync(dirname(join(dir, name)), { recursive: true });
  writeFileSync(join(dir, name), text, { flag: 'wx' });
}

/** Shares of one key: that many different ones, of which k are needed (test helper). */
function sharesOf(count: number, k: number): string[] {
  const { caseId, caseKeySha256 } = share();
  return Array.from({ length: count }, (_, i) => textOf(share({ caseId, caseKeySha256, k, n: 20, index: i + 1 })));
}

/**
 * What: The lines the check adds because of what lies in a case, compared
 *   with the same case without it.
 * Why: The sentences about key shares are not fixed yet, so the tests look at
 *   the names and numbers in whatever was added.
 * Security/quality: No control character may be in them.
 */
async function added(dir: string, without: string, lang: Lang, code: number): Promise<string> {
  const lines = async (at: string, want?: number): Promise<string[]> => {
    const r = await said(['case', 'check', at], { lang });
    if (want !== undefined) assert.equal(r.code, want, r.text);
    assertPlain(r.text, 'no control character is in the output');
    return r.text.split('\n').map((l) => l.replaceAll(at, '<case>'));
  };
  const usual = new Set(await lines(without));
  return (await lines(dir, code)).filter((l) => !usual.has(l)).join('\n');
}

/** A text without names, identifiers and hashes, so only its own numbers are left (test helper). */
const withoutNames = (text: string, names: readonly string[]): string =>
  [...names].sort((a, b) => b.length - a.length).reduce((t, n) => t.replaceAll(n, ''), text).replace(/[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{8,}…?/giu, '');

/** Shows that a text has these numbers (test helper). */
function hasNumbers(text: string, names: readonly string[], numbers: readonly number[]): void {
  const left = withoutNames(text, names);
  for (const n of numbers) assert.match(left, new RegExp(`(?<!\\d)${n}(?!\\d)`, 'u'), `the number ${n} is said: ${text}`);
}

/** The keyShares of a check, in a fixed order; fails if there are none (test helper). */
function sharesIn(found: Found): ShareSearch {
  assert.ok(found.keyShares !== undefined, 'the check found something');
  return ordered(found.keyShares as ShareSearch);
}

for (const layout of LAYOUTS) {
  describe(`the warning about key shares in an unencrypted case (${layout})`, () => {
    it('names the files and, for each case and key, how many there are and how many are needed', LIMIT, async () => {
      const [c, plain] = [await TestCase.make(layout), await TestCase.make(layout)];
      const names = ['first.json', 'second.txt', 'deep/third.json', '.hidden/fourth', 'other-a', 'other-b', 'other-c', 'other-d', 'other-e'];
      for (const [i, text] of [...sharesOf(4, 7), ...sharesOf(5, 13)].entries()) put(c.dir, names[i] as string, text);
      const found = await sameInJson(c.dir, 0, ['keyShares']);
      assert.deepEqual(sharesIn(found).groups.map((g) => [g.parts, g.needed, g.enough]).sort(), [[4, 7, false], [5, 13, false]]);
      for (const lang of LANGS) {
        const text = await added(c.dir, plain.dir, lang, 0);
        for (const n of names) assert.ok(text.includes(n), `${n} is named: ${text}`);
        hasNumbers(text, names, [4, 7, 5, 13]);
      }
    });

    it('says more once there are enough to open the case', LIMIT, async () => {
      const [few, many, plain] = await Promise.all([1, 2, 3].map(() => TestCase.make(layout)));
      assert.ok(few !== undefined && many !== undefined && plain !== undefined);
      const [a, b, c] = sharesOf(3, 3) as [string, string, string];
      // The same number of files both times; in one case two are the same share.
      for (const [i, text] of [a, b, b].entries()) put(few.dir, `part-${'xyz'[i] as string}`, text);
      for (const [i, text] of [a, b, c].entries()) put(many.dir, `part-${'xyz'[i] as string}`, text);
      assert.deepEqual([sharesIn(await sameInJson(few.dir, 0, ['keyShares'])).groups[0]?.enough, sharesIn(await sameInJson(many.dir, 0, ['keyShares'])).groups[0]?.enough], [false, true]);
      for (const lang of LANGS) {
        const words = async (x: TestCase): Promise<string> => withoutNames(await added(x.dir, plain.dir, lang, 0), []).replace(/\d+/gu, '#');
        const [less, more] = [await words(few), await words(many)];
        assert.ok(less !== '' && more.length > less.length, `more is said: ${less}\n${more}`);
      }
    });

    it('names a file that only looks like a key share', LIMIT, async () => {
      const [c, plain] = [await TestCase.make(layout), await TestCase.make(layout)];
      put(c.dir, 'looks-like.json', textOf(share({ k: 1 })));
      assert.deepEqual(sharesIn(await sameInJson(c.dir, 0, ['keyShares'])), { ...NOTHING, lookalikes: ['looks-like.json'] });
      for (const lang of LANGS) assert.ok((await added(c.dir, plain.dir, lang, 0)).includes('looks-like.json'));
    });

    it('names a file and a folder that could not be searched', { ...LIMIT, skip: NO_LOCKING }, async () => {
      const [c, plain] = [await TestCase.make(layout), await TestCase.make(layout)];
      put(c.dir, 'closed.json', 'x');
      put(c.dir, 'closed-folder/inside', 'x');
      const closed = ['closed.json', 'closed-folder'];
      for (const n of closed) chmodSync(join(c.dir, n), 0);
      try {
        assert.deepEqual(sharesIn(await sameInJson(c.dir, 0, ['keyShares'])), { ...NOTHING, unsearched: [...closed].sort() });
        for (const lang of LANGS) {
          const text = await added(c.dir, plain.dir, lang, 0);
          for (const n of closed) assert.ok(text.includes(n), text);
        }
      } finally {
        for (const n of closed) chmodSync(join(c.dir, n), 0o700);
      }
    });

    it('shows a file name without its control characters', { ...LIMIT, skip: NO_SUCH_NAMES }, async () => {
      const [c, plain] = [await TestCase.make(layout), await TestCase.make(layout)];
      put(c.dir, 'part\u001b[2K\u0007\u202egpj.json', textOf(share()));
      put(c.dir, 'like\u001b[2K.json', textOf(share({ k: 1 })));
      await sameInJson(c.dir, 0, ['keyShares']);
      const json = await said(['case', 'check', c.dir], { json: true });
      assertPlain(json.text, 'nor in the JSON output');
      for (const lang of LANGS) {
        // "added" looks for control characters.
        const text = await added(c.dir, plain.dir, lang, 0);
        for (const n of ['part?[2K??gpj.json', 'like?[2K.json']) assert.ok(text.includes(n), text);
      }
    });

    it('is not given for a case without any', LIMIT, async () => {
      assert.equal((await sameInJson((await TestCase.make(layout)).dir, 0, ['keyShares'])).keyShares, undefined);
    });
  });
}

describe('the warning about key shares in the storage of an unencrypted case', () => {
  it('names the capture that holds one, and the case still passes', LIMIT, async () => {
    const c = await whole.copy();
    const { captureId } = await objectOf(c, captures[1] as string);
    const folder = basename(captures[1] as string);
    // Stored as a step of its own, as no command takes it in.
    const planted = textOf(share({ k: 9 }));
    await (await ocflCase.readOcflCase(c.dir)).store.commitCapture(captureId, new Map([[`${folder}/notes.txt`, new TextEncoder().encode(planted)]]), new Date());
    const found = sharesIn(await sameInJson(c.dir, 0, ['keyShares']));
    assert.deepEqual([found.captures, found.groups.map((g) => [g.parts, g.needed])], [[folder], [[1, 9]]]);
    for (const lang of LANGS) {
      const text = await added(c.dir, whole.dir, lang, 0);
      assert.ok(text.includes(folder), text);
      hasNumbers(text, [folder, ...found.groups.flatMap((g) => g.files)], [1, 9]);
    }
  });

  it('says to take a file out only if it is loose, and to delete nothing in a stored capture', LIMIT, async () => {
    const TAKE_OUT = { de: /nehmen sie\b[^.]*\baus dem ordner/iu, en: /take\b[^.]*\bout of the folder/iu } as const;
    const LEAVE = { de: /löschen sie dort nichts/iu, en: /delete nothing there/iu } as const;
    // A valid share and a file that only looks like one get the same advice.
    for (const planted of [share({ k: 9 }), share({ k: 1 })]) for (const [stored, loose] of [[true, false], [false, true], [true, true]] as const) {
      const c = await whole.copy();
      const { captureId } = await objectOf(c, captures[1] as string);
      if (stored) await (await ocflCase.readOcflCase(c.dir)).store.commitCapture(captureId, new Map([[`${basename(captures[1] as string)}/notes.txt`, new TextEncoder().encode(textOf(planted))]]), new Date());
      if (loose) put(c.dir, 'loose.json', textOf(planted));
      for (const lang of LANGS) {
        const text = await added(c.dir, whole.dir, lang, 0);
        assert.deepEqual([LEAVE[lang].test(text), TAKE_OUT[lang].test(text)], [stored, loose], `stored: ${stored}, loose: ${loose}\n${text}`);
      }
    }
  });

  it('is given, too, for a loose one there, which stays the error it is', LIMIT, async () => {
    const [c, plain] = [await whole.copy(), await whole.copy()];
    put(c.dir, 'ocfl/loose.json', textOf(share({ k: 9 })));
    put(plain.dir, 'ocfl/loose.json', 'no share');
    const found = sharesIn(await sameInJson(c.dir, 1, ['keyShares']));
    assert.deepEqual([found.groups.map((g) => g.files), found.captures], [[['ocfl/loose.json']], []]);
    for (const lang of LANGS) {
      const text = await added(c.dir, plain.dir, lang, 1);
      assert.ok(text.includes('ocfl/loose.json'), text);
      hasNumbers(text, ['ocfl/loose.json'], [1, 9]);
    }
  });
});

/** A copy of an encrypted case (test helper). */
async function lockedCopy(format: string): Promise<Locked> {
  const from = locked.get(format) as Locked;
  const dir = newPath('locked');
  await cp(from.dir, dir, { recursive: true });
  return { ...from, dir };
}

for (const format of ['format 1', 'format 2']) {
  describe(`key shares in an encrypted case (${format})`, () => {
    it('that are sealed to their holders are not mentioned', LIMIT, async () => {
      const { dir } = await lockedCopy(format);
      assert.ok(readdirSync(join(dir, 'shares')).length > 0, 'there are some');
      const { code, event } = await checkEvent(dir);
      assert.deepEqual([code, event['ok'], Object.hasOwn(event, 'keyShares')], [0, true, false]);
      assert.equal((await checkSeal(dir)).unlisted, undefined);
      for (const lang of LANGS) {
        const { text } = await said(['case', 'check', dir], { lang });
        assert.doesNotMatch(text, /shares\/|Teilschlüssel|key share/iu);
      }
    });

    for (const file of ['a-part.json', 'shares/a-part.json']) {
      it(`that are plain are a warning, and the exit code stays: ${file}`, LIMIT, async () => {
        const [c, plain] = [await lockedCopy(format), await lockedCopy(format)];
        put(c.dir, file, c.plainShare);
        const want = await search(c.dir);
        assert.deepEqual(want.groups.map((g) => [g.files, g.parts, g.needed]), [[[file], 1, 2]]);
        const { code, event } = await checkEvent(c.dir);
        assert.equal(code, 0);
        assert.deepEqual(event['keyShares'] === undefined ? undefined : ordered(event['keyShares'] as ShareSearch), asJson(want));
        for (const lang of LANGS) {
          const text = await added(c.dir, plain.dir, lang, 0);
          assert.ok(text.includes(file), text);
          hasNumbers(text, [file], [1, 2]);
        }
      });
    }

    it('that are plain do not hide that the case is damaged, nor the other way round', LIMIT, async () => {
      const { dir, plainShare } = await lockedCopy(format);
      const item = readdirSync(join(dir, 'items')).find((n) => n.endsWith('.age')) as string;
      rmSync(join(dir, 'items', item));
      assert.equal((await said(['case', 'check', dir])).code, 1);
      put(dir, 'a-part.json', plainShare);
      const { code, event } = await checkEvent(dir);
      assert.deepEqual([code, event['ok']], [1, false]);
      assert.deepEqual((event['keyShares'] as ShareSearch | undefined)?.groups.map((g) => g.files), [['a-part.json']]);
      for (const lang of LANGS) assert.ok((await said(['case', 'check', dir], { lang })).text.includes('a-part.json'));
    });
  });

  describe(`a file in "shares/" that the seal does not name (${format})`, () => {
    it('is named by the check of the seal, but one the system put there is not', LIMIT, async () => {
      const { dir } = await lockedCopy(format);
      for (const n of ['.DS_Store', '._1.age']) put(dir, `shares/${n}`, 'x');
      assert.equal((await checkSeal(dir)).unlisted, undefined);
      put(dir, 'shares/new.age', 'x');
      const seal = await checkSeal(dir);
      assert.deepEqual([seal.ok, seal.unlisted], [true, ['shares/new.age']]);
      for (const lang of LANGS) {
        const r = await said(['case', 'check', dir], { lang });
        assert.equal(r.code, 0, r.text);
        assert.ok(r.text.includes(cliMessages(lang).unlistedFiles('shares/new.age')), r.text);
      }
    });

    /** Rekeys a case; "act" is what someone else does at the given point (test helper). */
    const rekey = async ({ dir, passphrase }: Locked, target: string, lang: Lang, at: string, act: () => void): Promise<{ code: number; text: string; reached: boolean }> => {
      let reached = false;
      const pause = async (point: string): Promise<void> => {
        if (point !== at || reached) return;
        reached = true;
        act();
      };
      const r = await said(['case', 'rekey', dir, target, '--passphrase', 'env:OLD', '--new-passphrase', 'env:NEXT'], { lang, hooks: { pause }, env: { OLD: passphrase, NEXT: 'meadow copper lantern orbit velvet thirteen' } });
      return { ...r, reached };
    };

    it('stops "case rekey" if it comes before the new case is in place', LIMIT, async () => {
      for (const lang of LANGS) {
        const [c, target] = [await lockedCopy(format), newPath('rekeyed')];
        const r = await rekey(c, target, lang, 'place-locked', () => put(c.dir, 'shares/new.age', 'x'));
        assert.equal(r.reached, true, r.text);
        assert.notEqual(r.code, 0, 'refused');
        assert.ok(r.text.includes(cliMessages(lang).cryptProblem('original-changed', 'shares/new.age')), r.text);
        assert.equal(existsSync(target), false, 'no new case is there');
      }
    });

    it('is named as new by "case rekey" if it comes after that', LIMIT, async () => {
      for (const lang of LANGS) {
        const [c, target] = [await lockedCopy(format), newPath('rekeyed')];
        const { signature } = await checkSeal(c.dir);
        const r = await rekey(c, target, lang, 'place-done', () => put(c.dir, 'shares/new.age', 'x'));
        assert.equal(r.reached, true, r.text);
        assert.equal(r.code, 1, r.text);
        assert.ok(r.text.includes(cliMessages(lang).rekeyOriginalChanged(c.dir, 'shares/new.age', signature?.fingerprint)), r.text);
      }
    });

    it('is no reason to stop "case rekey" if it was there from the start', LIMIT, async () => {
      const [c, target] = [await lockedCopy(format), newPath('rekeyed')];
      put(c.dir, 'shares/new.age', 'x');
      const r = await rekey(c, target, 'en', 'place-done', () => undefined);
      assert.deepEqual([r.reached, r.code], [true, 0], r.text);
    });
  });
}
