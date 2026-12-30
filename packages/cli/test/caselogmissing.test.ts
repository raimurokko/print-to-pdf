/**
 * What: Tests a case whose log is gone or empty: "case check" says so once,
 *   in words and as JSON, and never "OK"; every other command refuses the
 *   case and writes nothing. If a key file lies there that case.json does not
 *   name, both possible causes are said. A new case and one whose very first
 *   version is only not finished are not taken for it.
 * Why: Every case has at least the event with which it was opened. A log
 *   without any line is therefore never the state of a whole case, but what
 *   deleting or a copy that was stopped leaves behind.
 *   The older layout, a folder with one log file, is held to the same words.
 * Security/quality: Each command runs on a copy of its own. That it works on
 *   the whole case is shown first, so a refusal cannot come from a wrong
 *   call. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { DEVICE_ALG, DEVICE_SCHEMA } from '@print-to-pdf/core';
import { checkEvent, LANGS, PASSED, said, times } from './support/checksaid.ts';
import { cutBack } from './support/cutshort.ts';
import { saveCapture } from './support/keyshares.ts';
import { caseOps, cases, caseSign, changed, contents, newPath, ocfl, ocflCase, reasonOf, refused, removeAll, TestCase } from './support/signing.ts';

const { caseReportInput } = await import('../src/casereport.ts');
const { cliMessages } = await import('../src/messages.ts');
const { deviceFingerprint } = await import('../src/device.ts');

/** What the check and the commands that write into the log have to say, word for word. */
const TEXT = {
  de: 'Das Protokoll der Akte fehlt oder ist leer. Jede Akte hat mindestens das Ereignis ‚angelegt‘. Vermutlich wurden Dateien gelöscht oder nicht vollständig kopiert. Holen Sie die Akte aus einer Sicherung.',
  en: 'The case log is missing or empty. Every case has at least the event ‘opened’. Files were probably deleted or not fully copied. Restore the case from a backup.',
} as const;

/** What comes with it if there is a signing key file that case.json does not name, word for word. */
const KEY_ONLY = {
  de: 'Es gibt eine Schlüsseldatei, aber kein Ereignis. Entweder fehlen Dateien der Akte, oder das Anlegen wurde abgebrochen. Nur wenn die Akte sicher nie benutzt wurde: Legen Sie sie in einem neuen Ordner neu an.',
  en: 'There is a signing key file but no event. Either files of the case are missing, or making the case was cut short. Only if the case was surely never used: make it anew in a new folder.',
} as const;
/** The request to compare the last line, which a case without any line does not have. */
const COMPARE = { de: /bitte vergleichen|ereignis 0\b/iu, en: /please compare|event 0\b/iu } as const;

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 180_000 } as const;
const SIGNED = [false, true] as const;
const name = (signed: boolean): string => (signed ? 'signed' : 'never signed');

let captures: string[] = [];
let device: { file: string; id: string; fingerprint: string };
/** Whole cases: one with two captures, an open hand-over and, if signed, a device; and one that holds only a note. */
const full = new Map<boolean, TestCase>();
const noteOnly = new Map<boolean, TestCase>();
/** The same two in the older layout; with one capture and a plain log file. */
const olderFull = new Map<boolean, TestCase>();
const olderNoteOnly = new Map<boolean, TestCase>();

before(async () => {
  captures = await Promise.all([1, 2, 3].map((n) => saveCapture(newPath('captures'), n)));
  // Only the public record is needed; no device key is opened here.
  const records = [0, 1].map(() => ({ schema: DEVICE_SCHEMA, schemaVersion: 1, deviceId: randomUUID(), alg: DEVICE_ALG, publicKey: caseSign.newSigningKey().publicKey }) as const);
  const [known, other] = records.map((r) => ({ record: r, id: r.deviceId, fingerprint: deviceFingerprint(r) }));
  assert.ok(known !== undefined && other !== undefined);
  device = { file: newPath('device.json'), id: known.id, fingerprint: other.fingerprint };
  writeFileSync(device.file, JSON.stringify(other.record));
  for (const signed of SIGNED) {
    const c = await TestCase.make('ocfl', { signed });
    for (const capture of captures.slice(0, 2)) await ocflCase.importCapture(c.dir, capture, { copied: true });
    await ocflCase.ocflTransfer(c.dir, 'handed-over', { target: 'Lab' });
    if (signed) await ocflCase.ocflDevice(c.dir, 'add', { env: c.env, passphrase: 'signatur-passwort-456', record: known.record as never, confirm: known.fingerprint });
    full.set(signed, c);
    noteOnly.set(signed, await TestCase.make('ocfl', { signed, lines: 2 }));
    const older = await TestCase.make('folder', { signed });
    await cases.addToCase(older.dir, captures[0] as string);
    olderFull.set(signed, older);
    olderNoteOnly.set(signed, await TestCase.make('folder', { signed, lines: 2 }));
  }
}, LIMIT);
after(removeAll);

/**
 * What: Removes every object of the storage, but not the files that describe
 *   the storage itself.
 * Why: This is what "all objects gone" means; without those files the check
 *   fails for another reason.
 * Security/quality: Only in a copy made for one test.
 */
function dropObjects(c: TestCase): void {
  const root = join(c.dir, ocfl.OCFL_FOLDER);
  const folders = readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory() && e.name !== 'extensions');
  assert.ok(folders.length > 0, 'there was something to remove');
  for (const e of folders) rmSync(join(root, e.name), { recursive: true });
}

/** Removes the object with the case log and nothing else (test helper). */
const dropLog = async (c: TestCase): Promise<void> => rmSync(await c.logObject(), { recursive: true });

/**
 * What: Everything in a case, also in the folder for building versions and
 *   for locks, which "contents" leaves out.
 * Why: A command that refuses must leave nothing behind there, either.
 * Security/quality: Compares names and content; reads only.
 */
function everything(dir: string): Record<string, string> {
  const staging = Object.entries(contents(join(dir, ocfl.STAGING_FOLDER))).map(([path, what]) => [`${ocfl.STAGING_FOLDER}/${path}`, what] as const);
  return { ...contents(dir), ...Object.fromEntries(staging) };
}

/** Each state: the case it is made from, and how. */
const STATES: Readonly<Record<string, { readonly from: ReadonlyMap<boolean, TestCase>; readonly lose: (c: TestCase) => void | Promise<void> }>> = {
  'all objects are gone': { from: full, lose: dropObjects },
  'only the log is gone, in a case with only a note': { from: noteOnly, lose: dropLog },
  'the log is gone, the captures are still there': { from: full, lose: dropLog },
};

/** The file with the case log in the older layout. */
const olderLog = (c: TestCase): string => c.path('case-log.jsonl');
/** The same for the older layout, where the log is one file. */
const OLDER_STATES: typeof STATES = {
  'older layout, the log file is gone, the capture is still there': { from: olderFull, lose: (c) => rmSync(olderLog(c)) },
  'older layout, the log file is empty, the capture is still there': { from: olderFull, lose: (c) => writeFileSync(olderLog(c), '') },
  'older layout, the log file is gone, in a case with only a note': { from: olderNoteOnly, lose: (c) => rmSync(olderLog(c)) },
  'older layout, the log file holds only an empty line, in a case with only a note': { from: olderNoteOnly, lose: (c) => writeFileSync(olderLog(c), '\n') },
};
const ALL_STATES = { ...STATES, ...OLDER_STATES };

/** A copy of a whole case, brought into the state (test helper). */
async function lost(state: string, signed: boolean): Promise<TestCase> {
  const { from, lose } = ALL_STATES[state] as (typeof STATES)[string];
  const c = await (from.get(signed) as TestCase).copy();
  await lose(c);
  return c;
}

describe('the check of a case whose log is gone', () => {
  it('finds nothing in the cases these tests start from', LIMIT, async () => {
    for (const c of [full, noteOnly, olderFull, olderNoteOnly].flatMap((m) => [...m.values()])) {
      const r = await said(['case', 'check', c.dir]);
      assert.equal(r.code, 0, r.text);
      assert.match(r.text, PASSED);
    }
    // The request looked for below is there as long as there is a line.
    for (const c of [full, olderFull]) for (const lang of LANGS) assert.match((await said(['case', 'check', (c.get(true) as TestCase).dir], { lang })).text, COMPARE[lang]);
  });

  for (const state of Object.keys(ALL_STATES)) for (const signed of SIGNED) {
    it(`is an error, said once in both languages and in JSON: ${state} (${name(signed)})`, LIMIT, async () => {
      const c = await lost(state, signed);
      const before = contents(c.dir);
      const { code, event } = await checkEvent(c.dir);
      assert.deepEqual([code, event['ok'], event['logMissing']], [1, false, true]);
      assert.equal((await caseOps.checkAnyCase(c.dir) as { logMissing?: true }).logMissing, true);
      for (const lang of LANGS) {
        const r = await said(['case', 'check', c.dir], { lang });
        assert.equal(r.code, 1, r.text);
        assert.equal(times(r.text, TEXT[lang]), 1, r.text);
        assert.doesNotMatch(r.text, PASSED);
        assert.doesNotMatch(r.text, COMPARE[lang]);
      }
      assert.deepEqual(changed(before, contents(c.dir)), [], 'the check only reads');
    });
  }

  it('is the same error if the object is there, but holds no line', LIMIT, async () => {
    const c = await lost('only the log is gone, in a case with only a note', false);
    const { logObject } = JSON.parse(Buffer.from(c.json).toString()) as { logObject: string };
    await ocfl.addVersion(join(c.dir, ocfl.OCFL_FOLDER), `urn:uuid:${logObject}`, new Map([['signatures/1.json', new TextEncoder().encode('{}')]]), new Date(), join(c.dir, ocfl.STAGING_FOLDER));
    const { code, event } = await checkEvent(c.dir);
    assert.deepEqual([code, event['ok'], event['logMissing']], [1, false, true]);
  });

  it('says nothing of it for a new case', LIMIT, async () => {
    for (const signed of SIGNED) {
      const dir = newPath('new-case');
      const made = await said(['case', 'init', dir, ...(signed ? ['--signing-passphrase', 'env:SP'] : [])]);
      assert.equal(made.code, 0, made.text);
      const { code, event } = await checkEvent(dir);
      assert.deepEqual([code, event['ok'], Object.hasOwn(event, 'logMissing')], [0, true, false], name(signed));
      for (const lang of LANGS) {
        const r = await said(['case', 'check', dir], { lang });
        assert.equal(r.code, 0, r.text);
        assert.match(r.text, PASSED);
        assert.equal(times(r.text, TEXT[lang]), 0);
      }
    }
  });

  it('says only that a step was cut short if that was the very first one', LIMIT, async () => {
    for (const begun of ['inventory and hash old', 'hash old'] as const) {
      const c = await TestCase.make('ocfl');
      await cutBack(await c.logObject(), begun);
      const { code, event } = await checkEvent(c.dir);
      assert.deepEqual([code, event['ok'], event['begunStep'], Object.hasOwn(event, 'logMissing')], [1, false, true, false], begun);
      for (const lang of LANGS) assert.equal(times((await said(['case', 'check', c.dir], { lang })).text, TEXT[lang]), 0, begun);
    }
  });
});

/** Words for a case that was never made completely, and the advice to make it anew; the report keeps the English words of a finding. */
const NEVER_MADE = {
  de: /anlegen\b[^.]*abgebrochen|neu an(?:zu)?legen|neu an\b|nicht fertig|not made completely|cut short|anew/iu,
  en: /not made completely|not finished|cut short|anew/iu,
} as const;
/** The other possible cause, which must be said with it. */
const FILES_MISSING = /fehlen Dateien der Akte|files of the case are missing/iu;
/** What the report says of a missing log. */
const IN_REPORT = { de: 'Das Protokoll der Akte fehlt oder ist leer', en: 'The case log is missing or empty' } as const;

/** The findings on the cover of the case report (test helper). */
const reported = async (dir: string, lang: (typeof LANGS)[number]): Promise<readonly string[]> => (await caseReportInput(dir, { locale: lang })).check.problems;

describe('the advice for a case whose log is gone and whose case.json names a signing key', () => {
  for (const state of Object.keys(ALL_STATES)) {
    it(`is only to restore it, not to make it anew: ${state}`, LIMIT, async () => {
      const c = await lost(state, true);
      for (const lang of LANGS) {
        const { text } = await said(['case', 'check', c.dir], { lang });
        assert.equal(times(text, TEXT[lang]), 1, text);
        assert.doesNotMatch(text, NEVER_MADE[lang]);
      }
    });

    it(`is not to make it anew in the report, either, which names the finding: ${state}`, LIMIT, async () => {
      const c = await lost(state, true);
      for (const lang of LANGS) {
        const problems = await reported(c.dir, lang);
        assert.equal(problems.filter((p) => p === IN_REPORT[lang]).length, 1, problems.join('\n'));
        assert.doesNotMatch(problems.join('\n'), NEVER_MADE[lang]);
      }
    });
  }
});

/** Takes the signing key out of case.json and leaves the key file (test helper). */
function dropKeyField(c: TestCase): void {
  const { signing, ...rest } = JSON.parse(Buffer.from(c.json).toString()) as Record<string, unknown>;
  assert.ok(signing !== undefined, 'case.json named a key');
  c.json = new TextEncoder().encode(`${JSON.stringify(rest, null, 2)}\n`);
}

/**
 * What: A new case as a run leaves it that was ended from outside before
 *   the first event: a copy taken when only the key file is written.
 * Why: It looks the same as a used case that lost its log and the key in
 *   case.json; nobody can tell them apart.
 * Security/quality: The lock in the copy is made to look old.
 */
async function cutOff(layout: 'ocfl' | 'folder'): Promise<TestCase> {
  const c = new TestCase(layout);
  const base = newPath('cut-off');
  await c.init({ signed: true, hooks: { pause: async (point) => { if (point === 'sign-key-written') cpSync(c.dir, join(base, 'case'), { recursive: true }); } } });
  const cut = new TestCase(layout, base);
  cut.later();
  return cut;
}

/** Cases that hold a key file, but neither an event nor a key in case.json. */
const KEY_ONLY_CASES: Readonly<Record<string, () => Promise<TestCase>>> = {
  'a used case with captures': async () => {
    const c = await lost('all objects are gone', true);
    dropKeyField(c);
    return c;
  },
  'a used case with only a note': async () => {
    const c = await (noteOnly.get(true) as TestCase).copy();
    dropObjects(c);
    dropKeyField(c);
    return c;
  },
  'a new case cut off before its first event': () => cutOff('ocfl'),
};
/** The same in the older layout, where the signatures are files beside the log and are gone, too. */
const OLDER_KEY_ONLY_CASES: typeof KEY_ONLY_CASES = {
  ...Object.fromEntries(Object.keys(OLDER_STATES).map((state) => [state, async () => {
    const c = await lost(state, true);
    rmSync(c.path('signatures'), { recursive: true });
    dropKeyField(c);
    return c;
  }] as const)),
  'older layout, a new case cut off before its first event': () => cutOff('folder'),
};

describe('a case without any event, with a key file that case.json does not name', () => {
  /** Shows that being cut short is never said without the other cause (test helper). */
  const bothCauses = (lines: readonly string[], lang: (typeof LANGS)[number]): void => {
    for (const line of lines.filter((l) => NEVER_MADE[lang].test(l))) assert.match(line, FILES_MISSING);
  };

  for (const [what, make] of Object.entries({ ...KEY_ONLY_CASES, ...OLDER_KEY_ONLY_CASES })) {
    it(`is an error, and the check names both possible causes: ${what}`, LIMIT, async () => {
      const c = await make();
      assert.deepEqual([c.hasKeyFile, Object.hasOwn(JSON.parse(Buffer.from(c.json).toString()) as object, 'signing')], [true, false]);
      const before = everything(c.dir);
      const { code, event } = await checkEvent(c.dir);
      assert.deepEqual([code, event['ok'], event['logMissing']], [1, false, true]);
      for (const lang of LANGS) {
        const r = await said(['case', 'check', c.dir], { lang });
        assert.equal(r.code, 1, r.text);
        assert.deepEqual([times(r.text, TEXT[lang]), times(r.text, KEY_ONLY[lang])], [1, 1], r.text);
        assert.doesNotMatch(r.text, COMPARE[lang]);
        bothCauses(r.text.split('\n'), lang);
      }
      assert.deepEqual(changed(before, everything(c.dir)), [], 'the check only reads');
    });

    it(`is named in the report, never as cut short alone: ${what}`, LIMIT, async () => {
      const c = await make();
      const before = everything(c.dir);
      for (const lang of LANGS) {
        const problems = await reported(c.dir, lang);
        assert.equal(problems.filter((p) => p === IN_REPORT[lang]).length, 1, problems.join('\n'));
        bothCauses(problems, lang);
      }
      assert.deepEqual(changed(before, everything(c.dir)), [], 'the report only reads');
    });

    // Nothing is written into an older case any more; see below.
    if (what in OLDER_KEY_ONLY_CASES) continue;
    for (const command of ['case note', 'case add', 'case sign']) {
      it(`is refused with the same words, and nothing is written: ${what}, ${command}`, LIMIT, async () => {
        const { args } = COMMANDS[command] as (typeof COMMANDS)[string];
        for (const lang of LANGS) {
          const c = await make();
          const before = everything(c.dir);
          const r = await said(args(c.dir, newPath('target')), { lang });
          assert.notEqual(r.code, 0, r.text);
          assert.deepEqual([times(r.text, TEXT[lang]), times(r.text, KEY_ONLY[lang])], [1, 1], r.text);
          bothCauses(r.text.split('\n'), lang);
          assert.deepEqual(changed(before, everything(c.dir)), []);
        }
      });
    }
  }

  for (const [what, make] of Object.entries(OLDER_KEY_ONLY_CASES)) {
    it(`gets no key, and nothing is written: ${what}`, LIMIT, async () => {
      for (const lang of LANGS) {
        const c = await make();
        const before = everything(c.dir);
        // The command sends every older case to "migrate" ...
        const sign = await said(['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'], { lang });
        assert.notEqual(sign.code, 0, sign.text);
        assert.match(sign.text, /case migrate/u);
        // ... and the function for signing refuses this one with its words.
        const error = await refused(c, () => c.sign(), 'signing');
        assert.equal(reasonOf(error), 'broken');
        const text = cliMessages(lang).caseProblem('broken', error.message);
        assert.deepEqual([times(text, TEXT[lang]), times(text, KEY_ONLY[lang])], [1, 1], text);
        bothCauses(text.split('\n'), lang);
        assert.deepEqual(changed(before, everything(c.dir)), []);
      }
    });

    it(`is not moved, with the same words, and nothing is written: ${what}`, LIMIT, async () => {
      for (const lang of LANGS) {
        const c = await make();
        const before = everything(c.dir);
        const target = newPath('moved');
        const move = await said(['case', 'migrate', c.dir, target, '--signing-passphrase', 'env:SP'], { lang });
        assert.notEqual(move.code, 0, move.text);
        assert.deepEqual([times(move.text, TEXT[lang]), times(move.text, KEY_ONLY[lang])], [1, 1], move.text);
        bothCauses(move.text.split('\n'), lang);
        assert.deepEqual([changed(before, everything(c.dir)), existsSync(target)], [[], false]);
      }
    });
  }
});

/** Every other command on a case; "signed" for the ones that need a key, "capture" for the ones that need a capture. */
const COMMANDS: Readonly<Record<string, { readonly args: (dir: string, target: string, fingerprint?: string) => string[]; readonly signed?: true; readonly capture?: true }>> = {
  'case note': { args: (d) => ['case', 'note', d, '--note', 'afterwards'] },
  'case add': { args: (d) => ['case', 'add', d, captures[2] as string] },
  'case remove': { args: (d) => ['case', 'remove', d, basename(captures[1] as string)], capture: true },
  'case hand-over': { args: (d) => ['case', 'hand-over', d, '--to', 'Court'] },
  // Answers the hand-over that only the case with captures has.
  'case receive': { args: (d) => ['case', 'receive', d], capture: true },
  'case role': { args: (d) => ['case', 'role', d, '--actor', 'Kim', '--role', 'examiner'] },
  'case sign': { args: (d) => ['case', 'sign', d, '--signing-passphrase', 'env:SP'] },
  'case device add': { args: (d) => ['case', 'device', d, 'add', device.file, '--confirm', device.fingerprint, '--signing-passphrase', 'env:SP'], signed: true },
  'case device revoke': { args: (d) => ['case', 'device', d, 'revoke', device.id, '--reason', 'lost', '--signing-passphrase', 'env:SP'], signed: true, capture: true },
  // A device that does not know a signed case wants to be told its fingerprint.
  'case encrypt': { args: (d, target, fingerprint) => ['case', 'encrypt', d, target, '--passphrase', 'env:PP', ...(fingerprint === undefined ? [] : ['--case-fingerprint', fingerprint])] },
  'case prove': { args: (d) => ['case', 'prove', d, basename(captures[0] as string)], capture: true },
  custody: { args: (d) => ['custody', join(d, basename(captures[0] as string)), '--action', 'note', '--note', 'afterwards'], capture: true },
};

describe('any other command on a case whose log is gone', () => {
  for (const [command, { args, signed: needsKey, capture }] of Object.entries(COMMANDS)) {
    it(`is refused and writes nothing: ${command}`, LIMIT, async () => {
      const failures: string[] = [];
      for (const signed of needsKey === true ? [true] : SIGNED) {
        const whole = await (full.get(signed) as TestCase).copy();
        const fingerprint = (await whole.check()).signatures?.fingerprint;
        const works = await said(args(whole.dir, newPath('target'), fingerprint));
        assert.equal(works.code, 0, `it works on the whole case (${name(signed)}): ${works.text}`);
        for (const state of Object.keys(STATES)) {
          if (capture === true && STATES[state]?.from === noteOnly) continue;
          const c = await lost(state, signed);
          const before = everything(c.dir);
          const target = newPath('target');
          // Every state is looked at, also after one that failed.
          const r = await said(args(c.dir, target, state.includes('only a note') ? (await (noteOnly.get(signed) as TestCase).check()).signatures?.fingerprint : fingerprint)).catch((error: unknown) => ({ code: -1, text: `not caught: ${String(error)}` }));
          const wrote = changed(before, everything(c.dir));
          if (r.code <= 0 || wrote.length > 0 || existsSync(target)) failures.push(`${state} (${name(signed)}): code ${r.code}, changed: ${wrote.length} (${wrote.slice(-1).join('')}), target made: ${existsSync(target)}\n${r.text}`);
        }
      }
      assert.deepEqual(failures, []);
    });
  }
});

/** The commands that write a line or a signature into the case log. */
const WRITING = ['case note', 'case add', 'case remove', 'case hand-over', 'case receive', 'case role', 'case sign', 'case device add', 'case device revoke'] as const;

describe('a command that writes into a case whose log is gone', () => {
  for (const command of WRITING) {
    it(`says why it is refused, once and in both languages: ${command}`, LIMIT, async () => {
      const { args, signed: needsKey, capture } = COMMANDS[command] as (typeof COMMANDS)[string];
      const failures: string[] = [];
      for (const signed of needsKey === true ? [true] : SIGNED) for (const state of Object.keys(STATES)) {
        if (capture === true && STATES[state]?.from === noteOnly) continue;
        for (const lang of LANGS) {
          const c = await lost(state, signed);
          const r = await said(args(c.dir, newPath('target')), { lang });
          // case.json is as it was, so nothing speaks for a case never made.
          if (r.code === 0 || times(r.text, TEXT[lang]) !== 1 || NEVER_MADE[lang].test(r.text)) failures.push(`${state} (${name(signed)}, ${lang}): code ${r.code}\n${r.text}`);
        }
      }
      assert.deepEqual(failures, []);
    });
  }
});

describe('saving a page into a case whose log is gone', () => {
  /** Saves with "--case"; the browser is not there, and nothing listens at the address (test helper). */
  const save = (dir: string, lang: (typeof LANGS)[number]): ReturnType<typeof said> => {
    const folder = newPath('list');
    mkdirSync(folder);
    writeFileSync(join(folder, 'list.txt'), 'http://127.0.0.1:9/\n');
    return said([join(folder, 'list.txt'), '--case', dir, '--chrome', join(folder, 'no-browser'), '--no-adblock', '--no-time-sync', '--no-tdm-check', '--no-network-evidence', '--pdfa-check', 'off'], { lang });
  };

  it('is refused before the browser is started, says why, and writes nothing', LIMIT, async () => {
    const failures: string[] = [];
    for (const signed of SIGNED) for (const lang of LANGS) {
      // The whole case gets as far as the browser, so the call is right.
      const whole = await save((await (full.get(signed) as TestCase).copy()).dir, lang);
      assert.match(whole.text, /no-browser/u, whole.text);
      assert.equal(times(whole.text, TEXT[lang]), 0, whole.text);
      for (const state of Object.keys(STATES)) {
        const c = await lost(state, signed);
        const before = everything(c.dir);
        const r = await save(c.dir, lang);
        const wrote = changed(before, everything(c.dir));
        if (r.code === 0 || times(r.text, TEXT[lang]) !== 1 || r.text.includes('no-browser') || wrote.length > 0) failures.push(`${state} (${name(signed)}, ${lang}): code ${r.code}, changed: ${wrote.join(', ')}\n${r.text}`);
      }
    }
    assert.deepEqual(failures, []);
  });
});

describe('a command that copies an older case whose log is gone', () => {
  const COPYING: Readonly<Record<string, (dir: string, target: string, signed: boolean) => string[]>> = {
    'case migrate': (d, target, signed) => ['case', 'migrate', d, target, ...(signed ? ['--signing-passphrase', 'env:SP'] : [])],
    'case encrypt': (d, target) => ['case', 'encrypt', d, target, '--passphrase', 'env:PP'],
  };
  for (const [command, args] of Object.entries(COPYING)) {
    it(`says why it is refused; the old case stays as it is and no new one is made: ${command}`, LIMIT, async () => {
      const failures: string[] = [];
      for (const signed of SIGNED) {
        const whole = await (olderFull.get(signed) as TestCase).copy();
        const works = await said(args(whole.dir, newPath('target'), signed), { env: whole.env });
        assert.equal(works.code, 0, `it works on the whole case (${name(signed)}): ${works.text}`);
        for (const state of Object.keys(OLDER_STATES)) for (const lang of LANGS) {
          const c = await lost(state, signed);
          const before = everything(c.dir);
          const target = newPath('target');
          const r = await said(args(c.dir, target, signed), { lang, env: c.env });
          const wrote = changed(before, everything(c.dir));
          if (r.code === 0 || times(r.text, TEXT[lang]) !== 1 || NEVER_MADE[lang].test(r.text) || wrote.length > 0 || existsSync(target)) failures.push(`${state} (${name(signed)}, ${lang}): code ${r.code}, changed: ${wrote.join(', ')}, target made: ${existsSync(target)}\n${r.text}`);
        }
      }
      assert.deepEqual(failures, []);
    });
  }
});
