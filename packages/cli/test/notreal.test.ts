/**
 * What: Tests that "case check" reports a link and a named pipe in the place
 *   of every single entry of a case, in both layouts, signed and unsigned:
 *   by name, in both languages and as JSON, as what it is and not as lost or
 *   changed. Also a case.json of an encrypted case. The folder of the case
 *   itself, and what is above it, may be a link; the folder of the key file
 *   and the key file are a remark only, and work goes on.
 * Why: What a link leads to can be changed or lost without touching the
 *   case, so its content is not safely part of it. But the right bytes are
 *   still there: whoever reads "missing" puts an old backup over the case.
 *   Reading a pipe that nobody writes to waits for ever.
 * Security/quality: The entries are listed from the disk, so no kind is
 *   forgotten. The bytes behind each link are the right ones. Pipes are met
 *   by a second process only, one command after the other, with a limit for
 *   each. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { cpSync, existsSync, lstatSync, readdirSync, readlinkSync, renameSync, rmSync, symlinkSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { type Lang, LANGS, PASSED, said } from './support/checksaid.ts';
import { captureWithRecord, entriesOf, eventOf, exchange, HangsError, HERE, type Instead, NO_PIPES, NOT_REAL, REST, type Runner, sampleCase, type Sample, saysNotReal, SecondProcess, stateOf } from './support/notreal.ts';
import { caseOps, KEY_FILE, keyFile, type Layout, LAYOUTS, newKey, newPath, NO_LINKS, ocflCase, removeAll } from './support/signing.ts';

/** Longest time for one test; a table normally takes less than a minute. */
const LIMIT = { timeout: 900_000 } as const;
const KINDS = LAYOUTS.flatMap((layout) => [false, true].map((signed) => ({ layout, signed, what: `${layout}, ${signed ? 'signed' : 'never signed'}` })));
/** After so many held commands the rest of a table is not asked any more. */
const MOST_HELD = 3;

const samples = new Map<string, Sample>();
/** The sample of a kind (test helper). */
const sampleOf = (layout: Layout, signed: boolean): Sample => samples.get(`${layout} ${signed}`) as Sample;
before(async () => {
  for (const { layout, signed } of KINDS) samples.set(`${layout} ${signed}`, await sampleCase(layout, signed));
}, LIMIT);
after(removeAll);

/** Fields of the JSON event that would call something lost, changed or unreadable. */
const LOSSES = ['logMissing', 'storageMissing', 'filesLost', 'damagedStep', 'newerSteps', 'unreadable', 'custodyMismatch', 'incomplete'] as const;
/** The words for something lost, empty or changed. */
const LOST = /fehlt|fehlen|\bleer\b|geändert|verändert|entfernt|ungültig|missing|\bempty\b|changed|removed|not valid|no valid/iu;
/** A line of the check of the storage; it may name the entry in words of its own. */
const STORAGE_LINE = /^\s*(?:Ablage|storage) \(OCFL\)/u;
/** The remarks on the further time-stamps of the sample, which the whole case has, too. */
const STAMP_REMARK = /^\s*(?:Warnung|Achtung|Warning|Hinweis): .*(?:Zeitstempel|time-stamp)/u;

/**
 * What: Shows that the check fails because of these entries, names them in
 *   the given languages (both, if none are) and as JSON, and calls nothing
 *   lost.
 * Why: Each output is read by someone else: people and programs.
 * Security/quality: Every field for a loss is asked for by name. Only lines of
 *   the check of the storage may say more. Of case.json nothing else at all
 *   may be said than that the rest was not checked.
 */
async function reported(run: Runner, dir: string, names: readonly string[], langs: readonly Lang[] = LANGS): Promise<void> {
  const paths = names.map((n) => join(dir, ...n.split('/')));
  const json = await run(['case', 'check', dir], { json: true });
  const event = eventOf(json);
  assert.deepEqual([json.code, event['ok']], [1, false], 'the check fails (JSON)');
  assert.deepEqual([...((event['notReal'] as readonly string[] | undefined) ?? [])].sort(), [...paths].sort(), 'the JSON field "notReal"');
  for (const field of LOSSES) assert.equal(event[field], undefined, `JSON field "${field}": ${JSON.stringify(event[field])}`);
  for (const field of ['missing', 'changed', 'invalid', 'unlisted'] as const) assert.deepEqual(event[field] ?? [], [], `JSON field "${field}"`);
  assert.equal((event['stamps'] as { invalid?: number } | undefined)?.invalid ?? 0, 0, 'JSON: no time-stamp is called wrong');
  for (const problem of [event['problem'] ?? '', ...((event['signatures'] as { problems?: readonly string[] } | undefined)?.problems ?? [])]) assert.doesNotMatch(String(problem), LOST, 'JSON: a finding');
  for (const lang of langs) {
    const r = await run(['case', 'check', dir], { lang });
    assert.equal(r.code, 1, `the check fails (${lang}): ${r.text}`);
    assert.doesNotMatch(r.text, PASSED);
    saysNotReal(r.text, lang, paths);
    // The first line only says that the case failed.
    const others = r.err.split('\n').slice(1).filter((l) => !l.includes(NOT_REAL[lang][0]));
    if (names.includes('case.json')) assert.deepEqual([others.map((l) => l.trim()), r.out], [[REST[lang]], ''], 'nothing else is said');
    for (const line of [...others, ...r.out.split('\n')]) if (!STORAGE_LINE.test(line) && !STAMP_REMARK.test(line)) assert.doesNotMatch(line, LOST);
  }
}

/**
 * What: Puts a link or a pipe in the place of each entry, one after the
 *   other, and gives what was wrong with the answers, by entry.
 * Why: One list shows which kinds of entry nobody looks at. The languages
 *   take turns, as each check takes its time; case.json gets both.
 * Security/quality: Each entry is put back whatever happens, and the case
 *   must be as before at the end, or a later entry could be judged wrongly.
 *   Held commands take long, so after a few of them the table ends as
 *   failed.
 */
async function table(run: Runner, dir: string, instead: Instead): Promise<string[]> {
  const was = await stateOf(dir);
  const wrong: string[] = [];
  let held = 0;
  for (const [i, name] of entriesOf(dir).entries()) {
    const back = exchange(join(dir, ...name.split('/')), instead);
    try {
      await reported(run, dir, [name], name === 'case.json' ? LANGS : [LANGS[i % LANGS.length] as Lang]);
    } catch (error) {
      wrong.push(`${name}: ${(error as Error).message.replace(/\s+/gu, ' ').slice(0, 300)}`);
      if (error instanceof HangsError) held += 1;
    } finally {
      back();
    }
    if (held === MOST_HELD) {
      wrong.push('the entries after this one were not tried');
      break;
    }
  }
  assert.deepEqual(await stateOf(dir), was, 'the case is as before');
  return wrong;
}

describe('the sample cases with nothing exchanged', () => {
  for (const { layout, signed, what } of KINDS) {
    it(`pass the check and hold every kind of entry: ${what}`, LIMIT, async () => {
      const { c } = sampleOf(layout, signed);
      for (const lang of LANGS) {
        const r = await said(['case', 'check', c.dir], { lang });
        assert.equal(r.code, 0, r.text);
        assert.doesNotMatch(r.text, new RegExp(NOT_REAL[lang][0], 'u'));
      }
      assert.equal(Object.hasOwn(eventOf(await said(['case', 'check', c.dir], { json: true })), 'notReal'), false);
      const names = entriesOf(c.dir);
      for (const kind of [/^case\.json$/u, /^selectors\.json$/u, /_private\.json$/u, /1\.2\.tsr$/u, /1\.late\.tsr$/u, /manifest\.json$/u, layout === 'ocfl' ? /custody\/3\.json$/u : /_custody\.jsonl$/u, layout === 'ocfl' ? /log\/4\.jsonl$/u : /^case-log\.jsonl$/u, ...(layout === 'ocfl' ? [] : [/^case-log-signatures\/4\.dsig$/u, /^case-log-signatures\/device-[0-9a-f-]+\.json$/u, /_custody\/\d+\.dsig$/u, /_custody\/device-[0-9a-f-]+\.json$/u])]) assert.ok(names.some((n) => kind.test(n)), `${kind} in: ${names.join('\n')}`);
      assert.equal(names.filter((n) => /signatures\/\d+\.json$/u.test(n)).length, signed ? 2 : 0);
    });
  }
});

describe('a link to the moved original in the place of an entry', { skip: NO_LINKS }, () => {
  for (const { layout, signed, what } of KINDS) {
    it(`is reported as a link, for every entry of the case: ${what}`, LIMIT, async () => {
      assert.deepEqual(await table(HERE, sampleOf(layout, signed).c.dir, 'link'), []);
    });
  }

  for (const layout of LAYOUTS) {
    it(`is named with every other one, if there are several (${layout})`, LIMIT, async () => {
      const { c } = sampleOf(layout, false);
      const names = entriesOf(c.dir);
      const two = [names.find((n) => n.endsWith('.pdf')) as string, 'selectors.json'];
      const back = two.map((n) => exchange(join(c.dir, ...n.split('/')), 'link'));
      try {
        await reported(HERE, c.dir, two);
      } finally {
        for (const b of back) b();
      }
    });

    it(`is reported as a link also if it leads nowhere (${layout})`, LIMIT, async () => {
      const { c } = sampleOf(layout, true);
      const names = entriesOf(c.dir);
      for (const kind of [/^case\.json$/u, layout === 'ocfl' ? /log\/4\.jsonl$/u : /^case-log\.jsonl$/u, /manifest\.json$/u, /signatures\/1\.json$/u]) {
        const name = names.find((n) => kind.test(n)) as string;
        const path = join(c.dir, ...name.split('/'));
        const aside = newPath('aside');
        const back = exchange(path, 'link');
        try {
          // The original goes on to another place, which the link does not know.
          const original = readlinkSync(path);
          renameSync(original, aside);
          try {
            await reported(HERE, c.dir, [name]);
          } finally {
            renameSync(aside, original);
          }
        } finally {
          back();
        }
      }
    });
  }
});

describe('a named pipe in the place of an entry', { skip: NO_PIPES }, () => {
  for (const { layout, signed, what } of KINDS) {
    it(`is reported and holds nothing, for every entry of the case: ${what}`, LIMIT, async () => {
      const { c } = sampleOf(layout, signed);
      const second = await new SecondProcess(c.dir).ready();
      try {
        assert.deepEqual(await table((args, how) => second.said(args, how), c.dir, 'pipe'), []);
      } finally {
        await second.end();
      }
    });
  }
});

describe('a folder in the place of a file, and a file in the place of a folder', () => {
  /** The entries by layout, and what is put in their place. */
  const WRONG: ReadonlyArray<readonly [layout: Layout, entry: RegExp, instead: Instead]> = [
    ['folder', /^case\.json$/u, 'folder'],
    ['folder', /^case-log\.jsonl$/u, 'folder'],
    ['folder', /\/manifest\.json$/u, 'folder'],
    ['folder', /^signatures\/1\.json$/u, 'folder'],
    ['folder', /_custody\.jsonl$/u, 'folder'],
    ['folder', /^signatures$/u, 'file'],
    ['folder', /^case-log$/u, 'file'],
    ['folder', /__ptp$/u, 'file'],
    ['ocfl', /^case\.json$/u, 'folder'],
    ['ocfl', /\/v1\/inventory\.json$/u, 'folder'],
    ['ocfl', /\/v1\/content$/u, 'file'],
    ['ocfl', /\/v1$/u, 'file'],
  ];
  for (const [layout, entry, instead] of WRONG) {
    it(`is reported like a link, not as something lost: a ${instead} for ${entry.source} (${layout})`, LIMIT, async () => {
      const { c } = sampleOf(layout, true);
      // Every entry of this kind: the ones of the log and of the captures.
      const names = entriesOf(c.dir).filter((n) => entry.test(n));
      assert.notEqual(names.length, 0, 'there is such an entry');
      for (const name of names) {
        const back = exchange(join(c.dir, ...name.split('/')), instead);
        try {
          await reported(HERE, c.dir, [name]);
        } catch (error) {
          throw new Error(`${name}: ${(error as Error).message}`, { cause: error });
        } finally {
          back();
        }
      }
    });
  }

  it('below the content of a version it is a finding of the storage, with the path', LIMIT, async () => {
    // What lies there is compared with the inventory, not judged by its name.
    const { c } = sampleOf('ocfl', true);
    for (const kind of [/\/manifest\.json$/u, /\/signatures\/1\.json$/u, /\/log\/4\.jsonl$/u]) {
      const name = entriesOf(c.dir).find((n) => kind.test(n)) as string;
      const back = exchange(join(c.dir, ...name.split('/')), 'folder');
      try {
        for (const lang of LANGS) {
          const r = await said(['case', 'check', c.dir], { lang });
          assert.equal(r.code, 1, `${name}: ${r.text}`);
          assert.doesNotMatch(r.text, PASSED);
          assert.ok(r.text.includes(name.slice(name.indexOf('/content/') + '/content/'.length)), `the path is named: ${r.text}`);
        }
      } finally {
        back();
      }
    }
  });
});

describe('an object of the storage that holds nothing but an entry that is not real', { skip: NO_LINKS }, () => {
  for (const file of ['0=ocfl_object_1.1', 'inventory.json'] as const) {
    it(`is not called a capture whose files are gone: only a link for ${file}`, LIMIT, async () => {
      const { c: whole, folders } = sampleOf('ocfl', false);
      const c = await whole.copy();
      const inside = entriesOf(c.dir).find((n) => n.endsWith(`/content/${folders[1]}`)) as string;
      const object = inside.slice(0, inside.indexOf('/v1/'));
      for (const name of readdirSync(join(c.dir, ...object.split('/')))) if (name !== file) rmSync(join(c.dir, ...object.split('/'), name), { recursive: true });
      const name = `${object}/${file}`;
      exchange(join(c.dir, ...name.split('/')), 'link');
      const event = eventOf(await said(['case', 'check', c.dir], { json: true }));
      assert.deepEqual([event['ok'], event['notReal'], event['filesLost']], [false, [join(c.dir, ...name.split('/'))], undefined]);
    });
  }
});

describe('case.json of an encrypted case', () => {
  let locked = '';
  before(async () => {
    const { c } = sampleOf('ocfl', true);
    locked = newPath('locked');
    const made = await said(['case', 'encrypt', c.dir, locked, '--passphrase', 'env:PP'], { env: c.env });
    assert.equal(made.code, 0, made.text);
    const whole = await said(['case', 'check', locked]);
    assert.equal(whole.code, 0, whole.text);
  }, LIMIT);

  it('is reported as a link, and nothing else is said', { ...LIMIT, skip: NO_LINKS }, async () => {
    const back = exchange(join(locked, 'case.json'), 'link');
    try {
      await reported(HERE, locked, ['case.json']);
    } finally {
      back();
    }
  });

  it('is reported as a pipe, holds nothing, and nothing else is said', { ...LIMIT, skip: NO_PIPES }, async () => {
    const second = await new SecondProcess(sampleOf('ocfl', false).c.dir).ready();
    const back = exchange(join(locked, 'case.json'), 'pipe');
    try {
      await reported((args, how) => second.said(args, how), locked, ['case.json']);
    } finally {
      back();
      await second.end();
    }
  });

  /**
   * What: Shows that a link for the folder of the signatures is no finding in
   *   an encrypted case.
   * Why: This is today's limit: of an encrypted case only case.json is looked
   *   at for links. It may be changed later, on purpose.
   * Security/quality: The test keeps the limit in view, so that it cannot
   *   move unseen. It does not say that such a link is safe.
   */
  it('is the only entry looked at: a link for the folder of the signatures is no finding', { ...LIMIT, skip: NO_LINKS }, async () => {
    const path = join(locked, 'signatures');
    assert.ok(lstatSync(path).isDirectory(), 'the case has the folder');
    const back = exchange(path, 'link');
    try {
      const r = await said(['case', 'check', locked], { json: true });
      const event = eventOf(r);
      assert.deepEqual([r.code, event['ok'], Object.hasOwn(event, 'notReal')], [0, true, false], r.text);
    } finally {
      back();
    }
  });

  /**
   * What: Copies the encrypted case, and gives a command that writes into it.
   * Why: The commands that write look for links on a way of their own, not on
   *   that of the check.
   * Security/quality: Each test has its own copy and its own settings, so the
   *   new line and the remembered state touch no other test.
   */
  async function writing(): Promise<{ readonly dir: string; readonly handOver: (lang: Lang) => ReturnType<typeof said> }> {
    const { env } = await sampleOf('ocfl', true).c.copy();
    const dir = newPath('locked-copy');
    cpSync(locked, dir, { recursive: true });
    return { dir, handOver: (lang) => said(['case', 'hand-over', dir, '--to', 'Archive', '--passphrase', 'env:PP'], { lang, env }) };
  }

  /**
   * What: Shows that a command writes into an encrypted case whose folder of
   *   the signatures is a link.
   * Why: This is today's limit, as for the check: only case.json is looked at
   *   for links. It may be changed later, on purpose.
   * Security/quality: The test keeps the limit in view, so that it cannot
   *   move unseen. It does not say that such a link is safe.
   */
  it('is the only entry a command that writes looks at: a link for the folder of the signatures does not stop it', { ...LIMIT, skip: NO_LINKS }, async () => {
    const { dir, handOver } = await writing();
    const path = join(dir, 'signatures');
    assert.ok(lstatSync(path).isDirectory(), 'the case has the folder');
    exchange(path, 'link');
    const before = await stateOf(dir);
    for (const lang of LANGS) {
      const r = await handOver(lang);
      assert.equal(r.code, 0, r.text);
      for (const part of NOT_REAL[lang]) assert.ok(!r.text.includes(part), r.text);
    }
    assert.ok(lstatSync(path).isSymbolicLink(), 'the link is still there');
    assert.notDeepEqual(await stateOf(dir), before, 'the lines were written');
  });

  it('stops a command that writes if it is a link, and nothing changes', { ...LIMIT, skip: NO_LINKS }, async () => {
    const { dir, handOver } = await writing();
    const path = join(dir, 'case.json');
    const back = exchange(path, 'link');
    const before = await stateOf(dir);
    for (const lang of LANGS) {
      const r = await handOver(lang);
      assert.equal(r.code, 2, r.text);
      saysNotReal(r.text, lang, [path]);
      assert.deepEqual(await stateOf(dir), before, 'nothing in the case changed');
    }
    // The link was the only reason.
    back();
    const r = await handOver('en');
    assert.equal(r.code, 0, r.text);
  });
});

describe('a link on the way to a case', { skip: NO_LINKS }, () => {
  for (const { layout, signed, what } of KINDS) {
    it(`is no finding, neither the folder of the case nor one above it: ${what}`, LIMIT, async () => {
      const c = await sampleOf(layout, signed).c.copy();
      const [toCase, toAbove] = [newPath('to-case'), newPath('to-above')];
      symlinkSync(c.dir, toCase, 'dir');
      symlinkSync(c.base, toAbove, 'dir');
      const [folder] = sampleOf(layout, signed).folders;
      for (const dir of [toCase, join(toAbove, basename(c.dir))]) {
        for (const lang of LANGS) {
          const r = await said(['case', 'check', dir], { lang });
          assert.equal(r.code, 0, r.text);
          assert.match(r.text, PASSED);
        }
        // An older case takes no lines any more, whatever its path.
        if (layout === 'folder') continue;
        for (const args of [['case', 'note', dir, '--note', 'through the link'], ['custody', join(dir, folder), '--action', 'note', '--note', 'through the link']]) {
          const r = await said(args, { env: c.env });
          assert.equal(r.code, 0, r.text);
        }
        const after = await said(['case', 'check', dir]);
        assert.equal(after.code, 0, after.text);
      }
    });
  }
});

describe('the key file, or its folder, that is no real one', () => {
  /** The two places. */
  const PLACES = ['casekey', KEY_FILE] as const;
  /** The JSON fields "signingKeyFolderLinked" and whether there is "signingKeyFile": behind a linked folder the key file is as good as ever (test helper). */
  const remark = (place: string, instead: Instead): readonly [true | undefined, boolean] => (place === 'casekey' && instead === 'link' ? [true, false] : [undefined, true]);

  /**
   * What: Shows that the check only remarks on the key file, and that a note,
   *   a custody event, taking in a capture and encrypting still work.
   * Why: The evidence is whole without the key file; only signing needs it.
   * Security/quality: The case must pass its check afterwards as well.
   */
  async function goesOn(run: Runner, sample: Sample, place: string, instead: Instead): Promise<void> {
    const c = await sample.c.copy();
    const back = exchange(c.path(place), instead);
    try {
      const whole = async (): Promise<void> => {
        const event = eventOf(await run(['case', 'check', c.dir], { json: true }));
        assert.deepEqual([event['ok'], Object.hasOwn(event, 'notReal'), event['signingKeyFolderLinked'], Object.hasOwn(event, 'signingKeyFile')], [true, false, ...remark(place, instead)], JSON.stringify(event));
        for (const lang of LANGS) {
          const r = await run(['case', 'check', c.dir], { lang });
          assert.equal(r.code, 0, r.text);
          assert.match(r.text, PASSED);
          assert.match(r.err, /casekey/u, 'the remark');
          assert.equal(r.text.includes(NOT_REAL[lang][0]), false, r.text);
        }
      };
      await whole();
      const target = newPath('locked');
      const capture = await captureWithRecord(newPath('captures'), 3);
      for (const args of [
        ['case', 'note', c.dir, '--note', 'afterwards'],
        ['custody', join(c.dir, sample.folders[1]), '--action', 'note', '--note', 'afterwards'],
        ['case', 'add', c.dir, capture],
        ['case', 'encrypt', c.dir, target, '--passphrase', 'env:PP'],
      ]) {
        const r = await run(args, { env: { PRINT_TO_PDF_CONFIG_DIR: c.env['PRINT_TO_PDF_CONFIG_DIR'] } });
        assert.equal(r.code, 0, `${args.slice(0, 2).join(' ')}: ${r.text}`);
      }
      await whole();
      assert.equal((await run(['case', 'check', target])).code, 0);
    } finally {
      back();
    }
  }

  for (const place of PLACES) {
    it(`is a remark only, and work goes on: a link for ${place}`, { ...LIMIT, skip: NO_LINKS }, async () => {
      const sample = sampleOf('ocfl', true);
      await goesOn(HERE, sample, place, 'link');
      // Saving a page asks the guard first and then takes the capture in.
      const c = await sample.c.copy();
      const back = exchange(c.path(place), 'link');
      try {
        await caseOps.guardAnyCase(c.dir, { env: c.env });
        await ocflCase.importCapture(c.dir, await captureWithRecord(newPath('captures'), 4), { copied: false, withPrivateRecord: true });
        const r = await said(['case', 'check', c.dir]);
        assert.equal(r.code, 0, r.text);
      } finally {
        back();
      }
    });

    it(`is a remark only, and work goes on: a pipe for ${place}`, { ...LIMIT, skip: NO_PIPES }, async () => {
      const sample = sampleOf('ocfl', true);
      const second = await new SecondProcess(sample.c.dir).ready();
      try {
        await goesOn((args, how) => second.said(args, how), sample, place, 'pipe');
      } finally {
        await second.end();
      }
    });
  }

  it('is a remark only in a case in the older layout, too', { ...LIMIT, skip: NO_LINKS }, async () => {
    const { c } = sampleOf('folder', true);
    for (const place of PLACES) {
      const back = exchange(c.path(place), 'link');
      try {
        const r = await said(['case', 'check', c.dir], { json: true });
        const event = eventOf(r);
        assert.deepEqual([r.code, event['ok'], Object.hasOwn(event, 'notReal'), event['signingKeyFolderLinked'], Object.hasOwn(event, 'signingKeyFile')], [0, true, false, ...remark(place, 'link')], r.text);
      } finally {
        back();
      }
    }
  });
});

describe('a key file that case.json does not name', { skip: NO_LINKS }, () => {
  it('stops encrypting, also if the key file or its folder is a link', LIMIT, async () => {
    // The private copy that is encrypted leaves such a link out. The finding
    // that a key was taken out of case.json must not be left out with it.
    const { c: whole } = sampleOf('ocfl', false);
    for (const place of ['a real file', 'casekey', KEY_FILE] as const) {
      for (const lang of LANGS) {
        const c = await whole.copy();
        c.putKeyFile(await keyFile(newKey((await c.state()).caseId)));
        if (place !== 'a real file') exchange(c.path(place), 'link');
        const target = newPath('locked');
        const was = await stateOf(c.dir);
        const r = await said(['case', 'encrypt', c.dir, target, '--passphrase', 'env:PP'], { lang });
        assert.equal(r.code, 2, `${place}: ${r.text}`);
        assert.match(r.text, lang === 'de' ? /Schlüsseldatei/u : /key file/u, place);
        assert.equal(existsSync(target), false, `${place}: nothing is made`);
        assert.deepEqual(await stateOf(c.dir), was, place);
      }
    }
  });
});
