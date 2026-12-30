/**
 * What: Tests that no command writes into a case in which a link or a named
 *   pipe lies in the place of a file or folder, that the commands which only
 *   read fail and name the place, and that the case report shows the finding.
 * Why: A new line, signature or encrypted copy made over such a case would
 *   vouch for content that is not safely part of it.
 * Security/quality: After each refusal every entry of the case is compared,
 *   by kind and content. Each command first shows on a whole case that it
 *   works, so a refusal cannot come from a wrong command line. Pipes are met
 *   by a second process with a limit for each command. The authority for
 *   time-stamps is a server of this test on this computer.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, renameSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { type Lang, LANGS, PASSED, type Said, said } from './support/checksaid.ts';
import { type Answer, captureWithRecord, entriesOf, exchange, HangsError, type Instead, type Job, NO_PIPES, sampleCase, type Sample, saidStamping, saysNotReal, SecondProcess, stateOf } from './support/notreal.ts';
import { cases, type Layout, LAYOUTS, newPath, NO_LINKS, removeAll, type TestCase } from './support/signing.ts';

const { caseReportInput } = await import('../src/casereport.ts');
const { SearchError } = await import('../src/search.ts');
const { createDevice, deviceFingerprint } = await import('../src/device.ts');

/** Longest time for one test; a table normally takes some seconds. */
const LIMIT = { timeout: 900_000 } as const;
/** After so many held commands the rest of a table is not asked any more. */
const MOST_HELD = 3;
const SIGNING = ['--signing-passphrase', 'env:SP'] as const;

const samples = {} as Record<Layout, Sample>;
let capture = '';
let device = { file: '', fingerprint: '' };
let server: Server;
let authority = '';
let asked = 0;
/** The names of the settings that tell a program its folder for temporary files, and what they were. */
const TEMP = ['TMPDIR', 'TEMP', 'TMP'] as const;
const temp = TEMP.map((name) => process.env[name]);

before(async () => {
  // Saving a page makes a working folder; it must not lie in the shared one.
  const own = newPath('temp');
  mkdirSync(own);
  for (const name of TEMP) process.env[name] = own;
  for (const layout of LAYOUTS) {
    const sample = await sampleCase(layout, true);
    // "case receive" needs a hand-over to answer.
    if (layout === 'ocfl') {
      const r = await said(['case', 'hand-over', sample.c.dir, '--to', 'Court'], { env: sample.c.env });
      assert.equal(r.code, 0, r.text);
    } else await cases.removeOrNote(sample.c.dir, 'note', { note: 'one more' });
    samples[layout] = sample;
  }
  capture = await captureWithRecord(newPath('captures'), 3);
  const record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: newPath('device') });
  device = { file: newPath('device.json'), fingerprint: deviceFingerprint(record) };
  writeFileSync(device.file, JSON.stringify(record));
  server = createServer((_request, response) => {
    asked += 1;
    response.writeHead(500).end();
  });
  await new Promise<void>((resolve) => void server.listen(0, '127.0.0.1', resolve));
  authority = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
}, LIMIT);
after(async () => {
  await new Promise((resolve) => server.close(resolve));
  for (const [i, name] of TEMP.entries()) {
    const was = temp[i];
    if (was === undefined) delete process.env[name];
    else process.env[name] = was;
  }
  removeAll();
});

/** A command: its arguments for a case, a capture in it and a new path for its result. */
type Command = (dir: string, member: string, target: string) => readonly string[];
/** The one command that needs an authority for time-stamps. */
const STAMPING = 'custody --stamp-missing';

const WRITING: Readonly<Record<Layout, Readonly<Record<string, Command>>>> = {
  ocfl: {
    'case note': (d) => ['case', 'note', d, '--note', 'afterwards'],
    'case add': (d) => ['case', 'add', d, capture],
    'case remove': (d, m) => ['case', 'remove', d, m],
    'case hand-over': (d) => ['case', 'hand-over', d, '--to', 'Archive'],
    'case receive': (d) => ['case', 'receive', d],
    'case role': (d) => ['case', 'role', d, '--actor', 'Kim', '--role', 'examiner'],
    'case device add': (d) => ['case', 'device', d, 'add', device.file, '--confirm', device.fingerprint, ...SIGNING],
    'case sign': (d) => ['case', 'sign', d, ...SIGNING],
    custody: (d, m) => ['custody', join(d, m), '--action', 'note', '--note', 'afterwards'],
    [STAMPING]: (d, m) => ['custody', join(d, m), '--stamp-missing'],
    'case encrypt': (d, _m, t) => ['case', 'encrypt', d, t, '--passphrase', 'env:PP'],
  },
  // The older layout takes no new lines whatever its state; these two make a new case out of it.
  folder: {
    'case encrypt': (d, _m, t) => ['case', 'encrypt', d, t, '--passphrase', 'env:PP'],
    'case migrate': (d, _m, t) => ['case', 'migrate', d, t, ...SIGNING],
  },
};

/** Which entry is exchanged; each gives one entry of the case. */
type Place = 'capture' | 'log' | 'case.json' | 'selectors.json' | 'file of the capture';

/**
 * What: The path of an entry in the case, with "/".
 * Why: In OCFL the names of the folders above are only known to the case.
 * Security/quality: Taken from the list of what is on the disk; there must be
 *   one.
 */
function entryOf(layout: Layout, dir: string, member: string, place: Place): string {
  const names = entriesOf(dir);
  const file = names.find((n) => n.endsWith(`${member}/manifest.json`)) as string;
  const found = {
    capture: () => (layout === 'ocfl' ? file.slice(0, file.indexOf('/content/') + '/content'.length) : member),
    log: () => names.find((n) => (layout === 'ocfl' ? /\/content\/log\/1\.jsonl$/u : /^case-log\.jsonl$/u).test(n))?.replace(/\/log\/1\.jsonl$/u, ''),
    'case.json': () => 'case.json',
    'selectors.json': () => 'selectors.json',
    'file of the capture': () => file,
  }[place]();
  assert.ok(found !== undefined && names.includes(found), `${place} is there`);
  return found;
}

/** Does a piece of work in this process (test helper). */
async function here(job: Job): Promise<Answer> {
  if ('stamping' in job) return { said: await saidStamping(job.stamping, job.lang, job.authority) };
  if ('args' in job) return { said: await said(job.args, job.how) };
  const { check } = await caseReportInput(job.report, { locale: job.lang });
  return { report: { ok: check.ok, problems: check.problems } };
}
/** The work a command line is (test helper). */
const jobOf = (name: string, args: readonly string[], lang: Lang): Job => (name === STAMPING ? { stamping: args, lang, authority } : { args, how: { lang } });
/** What a command said, if it ended with an answer (test helper). */
function saidIn(answer: Answer): Said {
  assert.ok('said' in answer, `the command ends with an answer: ${JSON.stringify(answer)}`);
  return answer.said;
}

/** One case to try: a copy with one entry exchanged. */
interface Broken {
  readonly c: TestCase;
  readonly path: string;
  readonly member: string;
}

/**
 * What: Tries every given command on a copy of its own in which one entry is
 *   exchanged, and gives what was wrong, by command.
 * Why: A command that does not refuse changes its copy; the next one must not
 *   meet that.
 * Security/quality: What is judged is given by the test. A held command is
 *   ended by the second process; after a few the table ends as failed.
 */
async function table(layout: Layout, commands: readonly string[], place: Place, instead: Instead, judge: (name: string, broken: Broken, ask: (job: Job) => Promise<Answer>, lang: Lang) => Promise<void>): Promise<string[]> {
  const { c: whole, folders } = samples[layout];
  const second = instead === 'pipe' ? await new SecondProcess(whole.dir).ready() : undefined;
  const ask = (job: Job): Promise<Answer> => (second === undefined ? here(job) : second.ask(job));
  const wrong: string[] = [];
  let held = 0;
  try {
    for (const [i, name] of commands.entries()) {
      if (held === MOST_HELD) {
        wrong.push(`${name} and those after it were not tried`);
        break;
      }
      const c = await whole.copy();
      const path = join(c.dir, ...entryOf(layout, c.dir, folders[1], place).split('/'));
      exchange(path, instead);
      try {
        await judge(name, { c, path, member: folders[1] }, ask, LANGS[i % LANGS.length] as Lang);
      } catch (error) {
        wrong.push(`${name}: ${(error as Error).message.replace(/\s+/gu, ' ').slice(0, 300)}`);
        if (error instanceof HangsError) held += 1;
      }
    }
  } finally {
    await second?.end();
  }
  return wrong;
}

describe('the commands on a whole case', () => {
  for (const layout of LAYOUTS) {
    it(`work as they are given here (${layout})`, LIMIT, async () => {
      for (const [name, args] of Object.entries(WRITING[layout])) {
        const c = await samples[layout].c.copy();
        const before = await stateOf(c.dir);
        const target = newPath('target');
        const answers = asked;
        const r = saidIn(await here(jobOf(name, args(c.dir, samples[layout].folders[1], target), 'en')));
        // The authority of this test gives no time-stamps.
        assert.equal(r.code, name === STAMPING ? 1 : 0, `${name}: ${r.text}`);
        if (name === STAMPING) assert.ok(asked > answers, 'the authority was asked');
        else assert.ok(existsSync(target) || JSON.stringify(await stateOf(c.dir)) !== JSON.stringify(before), `${name} wrote something`);
      }
    });
  }
});

describe('a command that writes refuses a case with an entry that is not real', () => {
  /**
   * What: Shows that a command refuses, says why, and leaves everything as
   *   it was.
   * Why: One line too many cannot be taken back in a case.
   * Security/quality: No new case is begun either, and no authority is asked
   *   for a time-stamp of a line of this case.
   */
  const refuses = (layout: Layout) => async (name: string, { c, path, member }: Broken, ask: (job: Job) => Promise<Answer>, lang: Lang): Promise<void> => {
    const before = await stateOf(c.dir);
    const target = newPath('target');
    const answers = asked;
    const r = saidIn(await ask(jobOf(name, (WRITING[layout][name] as Command)(c.dir, member, target), lang)));
    const now = await stateOf(c.dir);
    assert.deepEqual(now, before, `nothing in the case changes (code ${r.code})`);
    assert.equal(existsSync(target), false, 'nothing new is made');
    assert.equal(asked, answers, 'no authority was asked');
    assert.equal(r.code, 2, r.text);
    saysNotReal(r.text, lang, [path]);
  };

  for (const layout of LAYOUTS) {
    const commands = Object.keys(WRITING[layout]);
    for (const place of ['capture', 'log', 'case.json'] as const) {
      it(`a link for: ${place} (${layout})`, { ...LIMIT, skip: NO_LINKS }, async () => {
        assert.deepEqual(await table(layout, commands, place, 'link', refuses(layout)), []);
      });
    }
    for (const place of ['file of the capture', 'case.json'] as const) {
      it(`a pipe for: ${place} (${layout})`, { ...LIMIT, skip: NO_PIPES }, async () => {
        assert.deepEqual(await table(layout, commands, place, 'pipe', refuses(layout)), []);
      });
    }
  }

  it('gives the reason "not-real" in the error, and the words in the JSON event', { ...LIMIT, skip: NO_LINKS }, async () => {
    const c = await samples.ocfl.c.copy();
    const path = join(c.dir, ...entryOf('ocfl', c.dir, samples.ocfl.folders[1], 'capture').split('/'));
    exchange(path, 'link');
    const { ocflRemoveOrNote } = await import('../src/ocflcase.ts');
    await assert.rejects(ocflRemoveOrNote(c.dir, 'note', { note: 'afterwards' }), (e: unknown) => e instanceof cases.CaseError && (e.reason as string) === 'not-real' && e.message.includes(path));
    for (const lang of LANGS) {
      const r = await said(['case', 'note', c.dir, '--note', 'afterwards'], { lang, json: true });
      const errors = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { event: string; code?: string; message?: string }).filter((e) => e.event === 'error');
      assert.deepEqual([r.code, errors.map((e) => e.code)], [2, ['usage']], r.text);
      saysNotReal(errors[0]?.message ?? '', lang, [path]);
    }
  });
});

describe('a command that only reads fails and names the entry that is not real', () => {
  /** Each command, and the entries it needs in the two layouts. */
  const READING: Readonly<Record<string, { readonly args: (dir: string, member: string) => readonly string[]; readonly needs: Readonly<Record<Layout, readonly Place[]>> }>> = {
    'case prove': { args: (d, m) => ['case', 'prove', d, m], needs: { ocfl: ['capture', 'log', 'case.json', 'file of the capture'], folder: ['capture', 'log', 'case.json', 'file of the capture'] } },
    search: { args: (d) => ['search', 'Page', d], needs: { ocfl: ['capture', 'log', 'case.json', 'file of the capture', 'selectors.json'], folder: ['capture', 'case.json', 'file of the capture', 'selectors.json'] } },
    'case selectors list': { args: (d) => ['case', 'selectors', d, 'list'], needs: { ocfl: ['case.json', 'selectors.json'], folder: ['case.json', 'selectors.json'] } },
    validate: { args: (d) => ['validate', d, '--pdfa-check', 'off'], needs: { ocfl: ['capture', 'log', 'case.json', 'file of the capture'], folder: ['capture', 'file of the capture'] } },
    'custody --list': { args: (d, m) => ['custody', join(d, m), '--list'], needs: { ocfl: ['capture', 'log', 'case.json'], folder: ['capture'] } },
  };

  /** Shows that a reading command fails with the path (test helper). */
  const fails = async (name: string, { c, path, member }: Broken, ask: (job: Job) => Promise<Answer>, lang: Lang): Promise<void> => {
    const r = saidIn(await ask({ args: (READING[name] as (typeof READING)[string]).args(c.dir, member), how: { lang } }));
    assert.notEqual(r.code, 0, `it fails: ${r.text}`);
    assert.ok(r.text.includes(path), `the path is named: ${r.text}`);
  };

  for (const layout of LAYOUTS) {
    it(`and works on a whole case (${layout})`, LIMIT, async () => {
      const { c, folders } = samples[layout];
      for (const [name, { args }] of Object.entries(READING)) {
        const r = await said(args(c.dir, folders[1]));
        assert.equal(r.code, 0, `${name}: ${r.text}`);
      }
    });
    for (const instead of ['link', 'pipe'] as const) {
      for (const place of ['capture', 'log', 'case.json', 'selectors.json', 'file of the capture'] as const) {
        const commands = Object.keys(READING).filter((n) => READING[n]?.needs[layout].includes(place));
        it(`a ${instead} for: ${place} (${layout})`, { ...LIMIT, skip: instead === 'link' ? NO_LINKS : NO_PIPES }, async () => {
          assert.deepEqual(await table(layout, commands, place, instead, fails), []);
        });
      }
    }
  }
});

describe('"validate" with one capture of a case', { skip: NO_LINKS }, () => {
  it('works with a whole one and refuses a link with its path (folder)', LIMIT, async () => {
    const { folders } = samples.folder;
    const c = await samples.folder.c.copy();
    const path = c.path(folders[1]);
    assert.equal((await said(['validate', path, '--pdfa-check', 'off'])).code, 0);
    exchange(path, 'link');
    for (const lang of LANGS) {
      const r = await said(['validate', path, '--pdfa-check', 'off'], { lang });
      assert.equal(r.code, 2, r.text);
      saysNotReal(r.text, lang, [path]);
    }
  });
});

describe('the field "encrypted" in case.json of a case that is not encrypted', { skip: NO_LINKS }, () => {
  // The field says that only case.json is to be looked at. The name of the
  // storage says that it is not true.
  for (const [what, value] of Object.entries({ null: null, false: false, 'an empty object': {}, 'a text': 'yes' })) {
    it(`does not open the way for a command through a link: ${what}`, LIMIT, async () => {
      const c = await samples.ocfl.c.copy();
      const file = c.path('case.json');
      writeFileSync(file, `${JSON.stringify({ ...(JSON.parse(readFileSync(file, 'utf8')) as object), encrypted: value }, null, 2)}\n`);
      const path = c.path('ocfl');
      const away = newPath('away');
      renameSync(path, away);
      symlinkSync(away, path, 'dir');
      const before = [await stateOf(c.dir), await stateOf(away)];
      for (const lang of LANGS) {
        const r = await said(['case', 'note', c.dir, '--note', 'afterwards'], { lang });
        assert.equal(r.code, 2, r.text);
        saysNotReal(r.text, lang, [path]);
      }
      assert.deepEqual([await stateOf(c.dir), await stateOf(away)], before, 'nothing changes, in the case and behind the link');
      assert.equal((await said(['case', 'check', c.dir])).code, 1);
    });
  }

  it('is no hindrance in a case that is encrypted', LIMIT, async () => {
    const { c } = samples.ocfl;
    const locked = newPath('locked');
    const made = await said(['case', 'encrypt', c.dir, locked, '--passphrase', 'env:PP'], { env: c.env });
    assert.equal(made.code, 0, made.text);
    const info = JSON.parse(readFileSync(join(locked, 'case.json'), 'utf8')) as Readonly<Record<string, unknown>>;
    assert.ok(Object.hasOwn(info, 'encrypted') && !String(info['layout']).includes('ocfl'), 'it does not name the open storage');
    const r = await said(['case', 'hand-over', locked, '--to', 'Archive', '--passphrase', 'env:PP'], { env: c.env });
    assert.equal(r.code, 0, r.text);
    assert.equal((await said(['case', 'check', locked], { env: c.env })).code, 0);
  });
});

describe('the marker ".incomplete" as a link that leads nowhere', { skip: NO_LINKS }, () => {
  it('counts as the marker: the check fails, and no line is written', LIMIT, async () => {
    const c = await samples.ocfl.c.copy();
    symlinkSync(newPath('nowhere'), c.path('.incomplete'));
    const before = await stateOf(c.dir);
    for (const lang of LANGS) {
      const checked = await said(['case', 'check', c.dir], { lang });
      assert.equal(checked.code, 1, checked.text);
      const r = await said(['case', 'note', c.dir, '--note', 'afterwards'], { lang });
      assert.equal(r.code, 2, r.text);
      assert.ok(r.text.includes('.incomplete'), r.text);
    }
    assert.deepEqual(await stateOf(c.dir), before);
  });
});

describe('the case report', () => {
  /** What the report calls such an entry. */
  const CALLED = { de: 'Link, Sonderdatei oder falsche Art von Eintrag', en: 'link, special file or wrong kind of entry' } as const;
  for (const layout of LAYOUTS) {
    for (const instead of ['link', 'pipe'] as const) {
      it(`is made, and shows the finding: a ${instead} (${layout})`, { ...LIMIT, skip: instead === 'link' ? NO_LINKS : NO_PIPES }, async () => {
        for (const place of ['capture', 'file of the capture', 'selectors.json'] as const) {
          const wrong = await table(layout, ['de', 'en'], place, instead, async (lang, { c, path }, ask) => {
            const answer = await ask({ report: c.dir, lang: lang as Lang });
            assert.ok('report' in answer, `the report is made: ${JSON.stringify(answer)}`);
            assert.equal(answer.report.ok, false, `it shows the case as whole: ${JSON.stringify(answer.report)}`);
            assert.ok(answer.report.problems.some((p) => p.includes(path) && p.includes(CALLED[lang as Lang])), `with the path: ${JSON.stringify(answer.report)}`);
            assert.doesNotMatch(answer.report.problems.join('\n'), PASSED);
          });
          assert.deepEqual(wrong, [], place);
        }
      });
    }
  }
});

describe('the case report, when case.json or the log is not real', { skip: NO_LINKS }, () => {
  /** The places by layout; in OCFL the log can be a link as a whole or in part. */
  const PLACES: Readonly<Record<Layout, Readonly<Record<string, (dir: string) => string>>>> = {
    folder: { 'case.json': () => 'case.json', 'the log': () => 'case-log.jsonl' },
    ocfl: {
      'case.json': () => 'case.json',
      'the object of the log': (d) => logEntry(d, /^(.*)\/v1\/content\/log\/1\.jsonl$/u),
      'the content of a version of the log': (d) => logEntry(d, /^(.*\/v1\/content)\/log\/1\.jsonl$/u),
      'a line of the log': (d) => logEntry(d, /^(.*\/v1\/content\/log\/1\.jsonl)$/u),
    },
  };
  /** The part of the path of the first line that the pattern keeps (test helper). */
  function logEntry(dir: string, keep: RegExp): string {
    const found = entriesOf(dir).map((n) => keep.exec(n)?.[1]).filter((n) => n !== undefined);
    assert.equal(found.length, 1);
    return found[0] as string;
  }

  for (const layout of LAYOUTS) for (const [place, entry] of Object.entries(PLACES[layout])) {
    it(`is refused with the path, and none is made: ${place} (${layout})`, LIMIT, async () => {
      // Without a log that surely belongs to the case, a report would list
      // events nobody can vouch for.
      const c = await samples[layout].c.copy();
      const path = join(c.dir, ...entry(c.dir).split('/'));
      exchange(path, 'link');
      await assert.rejects(caseReportInput(c.dir, { locale: 'en' }), (e: unknown) => e instanceof SearchError && e.reason === 'not-real' && e.message === path);
      for (const lang of LANGS) {
        const out = newPath('report');
        const r = await said(['case', 'report', c.dir, '--out', out, '--pdfa-check', 'off', '--chrome', newPath('no-browser')], { lang });
        assert.equal(r.code, 2, r.text);
        saysNotReal(r.text, lang, [path]);
        assert.equal(existsSync(out), false, 'no report');
      }
    });
  }
});

describe('the case report, when something else in the object of the log is not real', { skip: NO_LINKS }, () => {
  // Only the lines, and what they lie in or are named by, must be sure to be
  // those of the case. A statement or a stamp is a finding the report shows.
  for (const [what, keep] of Object.entries({
    'the older statement': /^.*\/content\/signatures\/1\.json$/u,
    'the newest statement': /^.*\/content\/signatures\/4\.json$/u,
    'the folder of the older statement': /^(.*\/content\/signatures)\/1\.json$/u,
    'the folder of the newest statement': /^(.*\/content\/signatures)\/4\.json$/u,
    'the folder of a stamp': /^(.*\/content\/stamps)\/1\.2\.tsr$/u,
  })) {
    it(`is made, and names the path: ${what}`, LIMIT, async () => {
      const c = await samples.ocfl.c.copy();
      const found = entriesOf(c.dir).map((n) => keep.exec(n)).filter((m) => m !== null);
      assert.equal(found.length, 1);
      const path = join(c.dir, ...(found[0]?.[1] ?? found[0]?.[0] as string).split('/'));
      const whole = await caseReportInput(c.dir, { locale: 'en' });
      assert.equal(whole.check.ok, true);
      exchange(path, 'link');
      for (const lang of LANGS) {
        const report = await caseReportInput(c.dir, { locale: lang });
        assert.equal(report.check.ok, false, 'not shown as whole');
        assert.ok(report.check.problems.some((p) => p.includes(path)), `with the path: ${JSON.stringify(report.check.problems)}`);
        assert.doesNotMatch(report.check.problems.join('\n'), PASSED);
        assert.equal(report.events.length, whole.events.length, 'every event is listed');
      }
    });
  }
});

describe('saving a page into a case', () => {
  /**
   * What: Tries to save a page of the server of this test into a case.
   * Why: The refusal must come before a page is loaded.
   * Security/quality: There is no browser at the path given, and every part
   *   that would use the network is switched off, so a refusal that is
   *   missing cannot reach anything either.
   */
  const save = (dir: string, lang: Lang): Promise<Said> => {
    // The tool takes a list of addresses in a file.
    const list = newPath('list.txt');
    writeFileSync(list, `${authority}\n`);
    return said([list, '--case', dir, '--chrome', newPath('no-browser'), '--no-adblock', '--no-time-sync', '--no-tdm-check', '--pdfa-check', 'off'], { lang });
  };

  it('gets as far as the browser with a whole case', LIMIT, async () => {
    const c = await samples.ocfl.c.copy();
    const r = await save(c.dir, 'en');
    assert.notEqual(r.code, 0, 'there is no browser');
    assert.match(r.text, /no-browser/u, r.text);
  });

  it('is refused before anything else if case.json or a capture is a link', { ...LIMIT, skip: NO_LINKS }, async () => {
    const { c: whole, folders } = samples.ocfl;
    const locked = newPath('locked');
    const made = await said(['case', 'encrypt', whole.dir, locked, '--passphrase', 'env:PP'], { env: whole.env });
    assert.equal(made.code, 0, made.text);
    for (const lang of LANGS) {
      for (const place of ['case.json', 'capture', 'case.json of an encrypted case'] as const) {
        const dir = place === 'case.json of an encrypted case' ? locked : (await whole.copy()).dir;
        const path = join(dir, ...(place === 'capture' ? entryOf('ocfl', dir, folders[1], place) : 'case.json').split('/'));
        const back = exchange(path, 'link');
        const was = await stateOf(dir);
        const before = asked;
        const r = await save(dir, lang);
        assert.equal(r.code, 2, `${place}: ${r.text}`);
        saysNotReal(r.text, lang, [path]);
        assert.equal(r.out, '', `${place}: nothing was begun`);
        assert.doesNotMatch(r.text, /no-browser/u);
        assert.equal(asked, before, `${place}: the page was not asked for`);
        assert.deepEqual(await stateOf(dir), was, `${place}: nothing was written`);
        back();
      }
    }
  });
});
