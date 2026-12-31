/**
 * What: Tests a signed case in which something wrong lies under the name of
 *   one of its entries in another spelling ("Signatures" for "signatures"):
 *   a link, a link that leads nowhere, or an entry of the wrong kind. On a
 *   drive that takes both spellings for one, the case never passes, and no
 *   command writes. On a drive that tells them apart such an entry is not
 *   the tool's business.
 * Why: On the usual drives of macOS and Windows the tool then reads this
 *   entry, but a list of the folder shows another name. If only the list is
 *   looked at, the signatures can be switched off without a word, and a
 *   changed case is called unchanged.
 * Security/quality: Which kind of drive it is, is asked of the drive. Each
 *   case is also tried with a changed title, which the signature alone can
 *   show, with and without the fingerprint and a remembered state. A case
 *   that passes must have had its signature checked. Everything behind the
 *   links is compared after a command. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { type Lang, LANGS, PASSED, type Said, said } from './support/checksaid.ts';
import { captureWithRecord, entriesOf, eventOf, NO_CASE_APART, NO_OTHER_SPELLING, NOT_REAL, sampleCase, type Sample, stateOf } from './support/notreal.ts';
import { type Layout, LAYOUTS, newPath, NO_LINKS, removeAll, sha, type TestCase } from './support/signing.ts';

const { caseReportInput } = await import('../src/casereport.ts');

/** Longest time for one test. */
const LIMIT = { timeout: 900_000 } as const;
/** Tests that need a drive with one spelling, and links. */
const ONE_SPELLING = { ...LIMIT, skip: NO_OTHER_SPELLING !== false ? NO_OTHER_SPELLING : NO_LINKS } as const;

const samples = {} as Record<Layout, Sample>;
const prints = {} as Record<Layout, string>;
let capture = '';
before(async () => {
  for (const layout of LAYOUTS) {
    samples[layout] = await sampleCase(layout, true);
    // The older layout does without this file, but knows its name.
    if (layout === 'folder') writeFileSync(samples[layout].c.path('AKTE.txt'), 'About this case\n');
    const event = eventOf(await said(['case', 'check', samples[layout].c.dir], { json: true }));
    prints[layout] = (event['signatures'] as { fingerprint: string }).fingerprint;
  }
  capture = await captureWithRecord(newPath('captures'), 3);
}, LIMIT);
after(removeAll);

/** One expected entry: the end of its name, whether it belongs to a capture, its other spelling, and what it has to be. */
interface Expected {
  readonly name: string;
  readonly other: string;
  readonly kind: 'file' | 'folder';
  readonly ofCapture?: true;
}
const COMMON: readonly Expected[] = [
  { name: 'case.json', other: 'Case.json', kind: 'file' },
  { name: 'AKTE.txt', other: 'Akte.txt', kind: 'file' },
  { name: 'selectors.json', other: 'Selectors.json', kind: 'file' },
];
/** The entries at the top of a case; those of a capture begin with the name of its folder. */
const EXPECTED: Readonly<Record<Layout, readonly Expected[]>> = {
  folder: [
    ...COMMON,
    { name: 'case-log.jsonl', other: 'Case-log.jsonl', kind: 'file' },
    { name: 'case-log', other: 'Case-log', kind: 'folder' },
    { name: 'case-log-signatures', other: 'Case-log-signatures', kind: 'folder' },
    { name: 'signatures', other: 'Signatures', kind: 'folder' },
    { name: '_custody.jsonl', other: '_Custody.jsonl', kind: 'file', ofCapture: true },
    { name: '_custody', other: '_Custody', kind: 'folder', ofCapture: true },
    { name: '_private.json', other: '_Private.json', kind: 'file', ofCapture: true },
  ],
  ocfl: [...COMMON, { name: 'ocfl', other: 'Ocfl', kind: 'folder' }, { name: '.ptp-staging', other: '.PTP-staging', kind: 'folder' }],
};

/** What lies there instead. */
const WRONG = ['a link', 'a link that leads nowhere', 'the wrong kind'] as const;
type Wrong = (typeof WRONG)[number];

/**
 * What: Moves an entry out of the case and puts something wrong there, under
 *   another spelling of its name; gives the place it was moved to.
 * Why: Behind the link are the right bytes, so only the entry is wrong.
 * Security/quality: Fails if the drive does not show the new name as it was
 *   written, as the test would then try the usual spelling.
 */
function misspell(path: string, other: string, kind: 'file' | 'folder', wrong: Wrong): string {
  const away = newPath('away');
  renameSync(path, away);
  if (wrong === 'the wrong kind') {
    if (kind === 'file') mkdirSync(other);
    else writeFileSync(other, '');
  } else symlinkSync(wrong === 'a link' ? away : newPath('nowhere'), other, kind === 'folder' ? 'dir' : 'file');
  assert.ok(readdirSync(dirname(other)).includes(basename(other)), 'the other spelling is on the disk');
  assert.ok(lstatSync(path, { throwIfNoEntry: false }) !== undefined, 'and is found under the usual one');
  return away;
}

/** Writes another title into case.json; no line of the log names it, only the signature shows it (test helper). */
function changeTitle(c: TestCase): void {
  const text = readFileSync(c.path('case.json'), 'utf8');
  assert.ok(text.includes('Hafen Nord'), 'the title is there');
  writeFileSync(c.path('case.json'), text.replace('Hafen Nord', 'Hafen Ost'));
}

/** Two paths are one on a drive that takes both spellings; which one is shown is left open (test helper). */
const same = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();
/** The entries the check names as not real (test helper). */
const notRealIn = (event: Readonly<Record<string, unknown>>): readonly string[] => (event['notReal'] ?? []) as readonly string[];
/** Shows that exactly these entries are named as not real, each once (test helper). */
function namesOnly(event: Readonly<Record<string, unknown>>, paths: readonly string[], why: string): void {
  assert.deepEqual(notRealIn(event).map((p) => p.toLowerCase()).sort(), paths.map((p) => p.toLowerCase()).sort(), `${why}: the entries that are not real`);
}

/**
 * What: Shows that a case with a signing key only passes if its signature was
 *   really checked: a valid statement was found, none was left unread, and
 *   nothing is wrong with them.
 * Why: This holds for every state of a case, whatever is wrong with it, so it
 *   also shows a way round the signature that nobody has thought of.
 * Security/quality: Asked of the JSON output, on which programs rely.
 */
function passesOnlyIfSigned(event: Readonly<Record<string, unknown>>, why: string): void {
  if (event['ok'] !== true) return;
  const signatures = event['signatures'] as { readonly fingerprint?: string; readonly signedUpTo?: number; readonly problems?: readonly string[]; readonly newerUnread?: true } | undefined;
  assert.ok(signatures?.fingerprint !== undefined && (signatures.signedUpTo ?? 0) > 0 && signatures.newerUnread === undefined && signatures.problems?.length === 0, `${why}: passes without a checked signature: ${JSON.stringify(signatures)}`);
}

/** How a check can be asked: with the fingerprint or not, on a device that knows the case or not. */
const ASKED = [[false, false], [true, false], [false, true], [true, true]] as const;

/** Checks a case in one of these ways, as JSON, and holds it to the rule above (test helper). */
async function checked(c: TestCase, [print, knows]: (typeof ASKED)[number], why: string): Promise<{ readonly code: number; readonly event: Readonly<Record<string, unknown>> }> {
  const r = await said(['case', 'check', c.dir, ...(print ? ['--case-fingerprint', prints[c.layout]] : [])], { json: true, ...(knows ? { env: c.env } : {}) });
  const event = eventOf(r);
  passesOnlyIfSigned(event, why);
  return { code: r.code, event };
}

/** Runs one check after the other and gives what was wrong, by name, so that one run shows every gap (test helper). */
async function each<T>(all: readonly T[], name: (one: T) => string, work: (one: T, i: number) => Promise<void>): Promise<void> {
  const wrong: string[] = [];
  for (const [i, one] of all.entries()) {
    await work(one, i).catch((error: unknown) => void wrong.push(`${name(one)}: ${(error as Error).message.replace(/\s+/gu, ' ').slice(0, 260)}`));
  }
  assert.deepEqual(wrong, []);
}

/** The usual path of an expected entry and its other spelling (test helper). */
function placeOf(c: TestCase, e: Expected): { readonly path: string; readonly other: string } {
  const of = e.ofCapture === true ? samples[c.layout].folders[0] : '';
  return { path: c.path(`${of}${e.name}`), other: c.path(`${of}${e.other}`) };
}

/** The commands that write into a case or make a new one of it. */
const WRITING: Readonly<Record<Layout, Readonly<Record<string, (dir: string, target: string) => readonly string[]>>>> = {
  ocfl: {
    'case note': (d) => ['case', 'note', d, '--note', 'afterwards'],
    'case add': (d) => ['case', 'add', d, capture],
    'case sign': (d) => ['case', 'sign', d, '--signing-passphrase', 'env:SP'],
    'case selectors add': (d) => ['case', 'selectors', d, 'add', 'quay'],
    'case encrypt': (d, t) => ['case', 'encrypt', d, t, '--passphrase', 'env:PP'],
  },
  folder: {
    'case selectors add': (d) => ['case', 'selectors', d, 'add', 'quay'],
    'case encrypt': (d, t) => ['case', 'encrypt', d, t, '--passphrase', 'env:PP'],
    'case migrate': (d, t) => ['case', 'migrate', d, t, '--signing-passphrase', 'env:SP'],
  },
};

/** What lies at a path outside the case: the bytes of a file, or everything in a folder (test helper). */
async function outside(path: string): Promise<unknown> {
  return lstatSync(path).isDirectory() ? stateOf(path) : sha(readFileSync(path));
}

/**
 * What: Shows that every command that writes refuses this case, and that
 *   nothing changes in it or at the place its link leads to.
 * Why: Through such a link a command could write outside the case.
 * Security/quality: "names" is the path that has to be in the message, if one
 *   is asked for. After a command that did not refuse the rest is not tried,
 *   as the case is no longer the same.
 */
async function noneWrites(c: TestCase, away: string, names?: string): Promise<void> {
  for (const [i, [name, args]] of Object.entries(WRITING[c.layout]).entries()) {
    const lang = LANGS[i % LANGS.length] as Lang;
    const before = [await stateOf(c.dir), await outside(away)];
    const target = newPath('target');
    const r = await said(args(c.dir, target), { lang, env: c.env });
    assert.deepEqual([r.code, existsSync(target)], [2, false], `${name}: ${r.text}`);
    assert.deepEqual([await stateOf(c.dir), await outside(away)], before, `${name}: nothing changes, in the case and outside`);
    if (names !== undefined) saysPath(r, lang, names);
  }
}

/** Shows that the message about an entry that is not real is there once, with this path in one of its spellings (test helper). */
function saysPath(r: Said, lang: Lang, path: string): void {
  const [begin, end] = NOT_REAL[lang];
  const parts = r.text.split(begin);
  assert.equal(parts.length, 2, `the message is there once: ${r.text}`);
  assert.ok(same((parts[1] as string).split(end)[0] as string, path), `with the path: ${r.text}`);
}

describe('the whole samples', () => {
  for (const layout of LAYOUTS) {
    it(`pass in every way they are asked here, and hold every entry named here (${layout})`, LIMIT, async () => {
      const c = await samples[layout].c.copy();
      for (const how of ASKED) assert.deepEqual([(await checked(c, how, 'whole')).code], [0]);
      for (const e of EXPECTED[layout]) assert.ok(existsSync(placeOf(c, e).path), e.name);
      const top = readdirSync(c.dir).filter((n) => !['casekey', ...samples[layout].folders].includes(n)).map((n) => samples[layout].folders.reduce((left, f) => (left.startsWith(f) ? left.slice(f.length) : left), n));
      assert.deepEqual([...new Set(top)].sort(), EXPECTED[layout].map((e) => e.name).sort(), 'every entry at the top is tried below');
      changeTitle(c);
      for (const how of ASKED) assert.deepEqual([(await checked(c, how, 'title')).code], [1], 'a changed title is found');
    });

    it(`are not refused by the commands used here (${layout})`, LIMIT, async () => {
      for (const [name, args] of Object.entries(WRITING[layout])) {
        const c = await samples[layout].c.copy();
        const r = await said(args(c.dir, newPath('target')), { env: c.env });
        assert.equal(r.code, 0, `${name}: ${r.text}`);
      }
    });
  }
});

describe('something wrong under another spelling of an expected name', () => {
  for (const layout of LAYOUTS) for (const wrong of WRONG) {
    it(`never passes and is named, also with a changed title: ${wrong} (${layout})`, ONE_SPELLING, async () => {
      await each(EXPECTED[layout].flatMap((e) => [false, true].map((title) => ({ e, title }))), ({ e, title }) => `${e.other}${title ? ', title changed' : ''}`, async ({ e, title }, i) => {
        const c = await samples[layout].c.copy();
        if (title) changeTitle(c);
        const { path, other } = placeOf(c, e);
        misspell(path, other, e.kind, wrong);
        for (const how of title ? ASKED : ASKED.slice(0, 1)) {
          const { code, event } = await checked(c, how, `fingerprint ${how[0]}, remembered ${how[1]}`);
          assert.deepEqual([code, event['ok']], [1, false], `fingerprint ${how[0]}, remembered ${how[1]}`);
          namesOnly(event, [path], 'check');
        }
        const lang = LANGS[i % LANGS.length] as Lang;
        const r = await said(['case', 'check', c.dir], { lang });
        assert.equal(r.code, 1, r.text);
        assert.doesNotMatch(r.text, PASSED);
        saysPath(r, lang, path);
      });
    });

    it(`stops every command that writes: ${wrong} (${layout})`, ONE_SPELLING, async () => {
      await each(EXPECTED[layout], (e) => e.other, async (e) => {
        const c = await samples[layout].c.copy();
        const { path, other } = placeOf(c, e);
        await noneWrites(c, misspell(path, other, e.kind, wrong), path);
      });
    });

    it(`is a finding of the case report, or there is no report: ${wrong} (${layout})`, ONE_SPELLING, async () => {
      await each(EXPECTED[layout], (e) => e.other, async (e) => {
        const c = await samples[layout].c.copy();
        const { path, other } = placeOf(c, e);
        misspell(path, other, e.kind, wrong);
        const answer = await caseReportInput(c.dir, { locale: 'en' }).then((r) => [r.check.ok, r.check.problems.join('\n')] as const, (error: Error) => [false, error.message] as const);
        assert.equal(answer[0], false, 'not shown as whole');
        assert.ok(answer[1].toLowerCase().includes(path.toLowerCase()), `with the path: ${answer[1]}`);
      });
    });
  }
});

describe('the folder of the signatures under another spelling', () => {
  /** What is made of each statement in it. */
  const INSIDE: Readonly<Record<string, (path: string) => void>> = {
    'links that lead nowhere': (p) => {
      rmSync(p);
      symlinkSync(newPath('nowhere'), p);
    },
    folders: (p) => {
      rmSync(p);
      mkdirSync(p);
    },
  };

  it('is as good as ever if it is a real one, and the signature is checked', ONE_SPELLING, async () => {
    const c = await samples.folder.c.copy();
    renameSync(c.path('signatures'), c.path('Signatures'));
    assert.ok(readdirSync(c.dir).includes('Signatures'));
    for (const how of ASKED) assert.equal((await checked(c, how, 'renamed')).code, 0);
    changeTitle(c);
    for (const how of ASKED) assert.equal((await checked(c, how, 'renamed, title changed')).code, 1);
  });

  for (const [what, make] of Object.entries(INSIDE)) for (const title of [false, true]) {
    it(`does not pass with ${what} in it${title ? ' and a changed title' : ''}, and each is named once`, ONE_SPELLING, async () => {
      const c = await samples.folder.c.copy();
      if (title) changeTitle(c);
      renameSync(c.path('signatures'), c.path('Signatures'));
      const names = readdirSync(c.path('Signatures'));
      assert.equal(names.length, 2);
      for (const n of names) make(c.path(`Signatures/${n}`));
      for (const how of ASKED) {
        const { code, event } = await checked(c, how, what);
        assert.deepEqual([code, event['ok']], [1, false]);
        namesOnly(event, names.map((n) => c.path(`signatures/${n}`)), what);
      }
      const away = newPath('nothing');
      mkdirSync(away);
      await noneWrites(c, away);
    });
  }

  it('does not pass if it holds only a folder with the name of a statement that never was', ONE_SPELLING, async () => {
    const c = await samples.folder.c.copy();
    changeTitle(c);
    rmSync(c.path('signatures'), { recursive: true });
    mkdirSync(c.path('Signatures/9.json'), { recursive: true });
    for (const how of ASKED) assert.equal((await checked(c, how, '9.json')).code, 1);
  });

  it('does not pass in the storage either, whatever lies there', ONE_SPELLING, async () => {
    const cases = [...WRONG, ...Object.keys(INSIDE)].flatMap((wrong) => ['1', '4'].map((n) => ({ wrong, n })));
    await each(cases, ({ wrong, n }) => `${wrong}, statement ${n}`, async ({ wrong, n }) => {
      const c = await samples.ocfl.c.copy();
      changeTitle(c);
      const statement = entriesOf(c.dir).find((x) => x.endsWith(`/content/signatures/${n}.json`)) as string;
      const folder = join(c.dir, ...statement.split('/').slice(0, -1));
      const other = join(dirname(folder), 'Signatures');
      const inside = INSIDE[wrong];
      if (inside === undefined) misspell(folder, other, 'folder', wrong as Wrong);
      else {
        renameSync(folder, other);
        inside(join(other, `${n}.json`));
      }
      for (const how of ASKED) assert.equal((await checked(c, how, wrong)).code, 1);
    });
  });
});

describe('a case with a signing key and statements that are gone or no good', () => {
  /** The paths of the two statements on the disk (test helper). */
  const statements = (c: TestCase): string[] => entriesOf(c.dir).filter((n) => /(?:^|\/content\/)signatures\/[14]\.json$/u.test(n)).map((n) => join(c.dir, ...n.split('/')));
  const DAMAGES: Readonly<Record<string, (c: TestCase) => void>> = {
    'all statements are gone': (c) => statements(c).forEach((p) => rmSync(p)),
    'the folders of the statements are gone': (c) => statements(c).forEach((p) => rmSync(dirname(p), { recursive: true, force: true })),
    'all statements are empty': (c) => statements(c).forEach((p) => writeFileSync(p, '')),
    'all statements are links that lead nowhere': (c) => statements(c).forEach((p) => {
      rmSync(p);
      symlinkSync(newPath('nowhere'), p);
    }),
    'the title is changed': changeTitle,
    'the title is changed and all statements are gone': (c) => {
      changeTitle(c);
      statements(c).forEach((p) => rmSync(p));
    },
    'the key file and all statements are gone': (c) => {
      rmSync(c.path('casekey'), { recursive: true });
      statements(c).forEach((p) => rmSync(p));
    },
  };
  for (const layout of LAYOUTS) {
    it(`never passes without a checked signature (${layout})`, { ...LIMIT, skip: NO_LINKS }, async () => {
      await each(Object.entries(DAMAGES), ([what]) => what, async ([what, damage]) => {
        const c = await samples[layout].c.copy();
        assert.equal(statements(c).length, 2);
        damage(c);
        for (const how of ASKED) assert.equal((await checked(c, how, what)).code, 1);
      });
    });
  }
});

describe('a capture folder under another spelling', () => {
  for (const wrong of WRONG) {
    it(`never passes, and no command writes: ${wrong}`, ONE_SPELLING, async () => {
      for (const title of [false, true]) {
        const c = await samples.folder.c.copy();
        if (title) changeTitle(c);
        const folder = samples.folder.folders[0];
        const away = misspell(c.path(folder), c.path(folder.replace(/__ptp$/u, '__PTP')), 'folder', wrong);
        for (const how of ASKED) assert.equal((await checked(c, how, wrong)).code, 1);
        await noneWrites(c, away);
      }
    });

    it(`never passes together with its chain of custody under another spelling, and no command writes: ${wrong} for the chain`, ONE_SPELLING, async () => {
      // The name of the chain is made of the name of the folder, and that one
      // is not in the list of the case either.
      for (const title of [false, true]) {
        const c = await samples.folder.c.copy();
        if (title) changeTitle(c);
        const folder = samples.folder.folders[0];
        renameSync(c.path(folder), c.path(folder.replace(/__ptp$/u, '__PTP')));
        const away = misspell(c.path(`${folder}_custody.jsonl`), c.path(`${folder}_Custody.jsonl`), 'file', wrong);
        for (const how of ASKED) assert.equal((await checked(c, how, wrong)).code, 1);
        await noneWrites(c, away);
      }
    });
  }

  /** What is said of a chain that no longer fits the log; here nobody can know. */
  const CUT_BACK = { de: /gekürzt|abgeschnitten|umgeschrieben|passt nicht mehr/iu, en: /cut (?:back|off|short)|rewritten|no longer (?:matches|fits)/iu } as const;

  for (const n of [0, 1] as const) {
    it(`has its chain of custody named, if that is a link and nothing else of the capture has its usual name: capture ${n + 1}`, ONE_SPELLING, async () => {
      // The name of the chain can then only be made of the folder's own name
      // in the other spelling; no neighbour in the usual one leads to it.
      const c = await samples.folder.c.copy();
      const folder = samples.folder.folders[n];
      const renamed = folder.replace(/__ptp$/u, '__PTP');
      const path = c.path(`${folder}_custody.jsonl`);
      for (const ending of ['_custody', '_private.json']) rmSync(c.path(`${folder}${ending}`), { recursive: true, force: true });
      renameSync(c.path(folder), c.path(renamed));
      const away = misspell(path, c.path(`${folder}_Custody.jsonl`), 'file', 'a link');
      assert.deepEqual(readdirSync(c.dir).filter((x) => same(x.slice(0, folder.length), folder)).sort(), [renamed, `${folder}_Custody.jsonl`].sort(), 'nothing else of the capture is there');
      for (const how of ASKED) {
        const { code, event } = await checked(c, how, 'chain');
        assert.deepEqual([code, event['ok'], event['custodyMismatch'] ?? []], [1, false, []]);
        namesOnly(event, [path], 'chain');
      }
      const before = [await stateOf(c.dir), await outside(away)];
      for (const lang of LANGS) {
        const r = await said(['case', 'check', c.dir], { lang });
        assert.equal(r.code, 1, r.text);
        assert.doesNotMatch(r.text, PASSED);
        saysPath(r, lang, path);
        assert.doesNotMatch(r.text, CUT_BACK[lang]);
        for (const name of [renamed, folder]) {
          const written = await said(['custody', c.path(name), '--action', 'note', '--note', 'x'], { lang });
          assert.equal(written.code, 2, `${name}: ${written.text}`);
          saysPath(written, lang, path);
        }
      }
      assert.deepEqual([await stateOf(c.dir), await outside(away)], before, 'nothing changes, in the case and outside');
      await noneWrites(c, away, path);
    });
  }
});

describe('another spelling on a drive that tells upper case from lower case', () => {
  for (const layout of LAYOUTS) {
    it(`is someone else's entry next to a whole case, and work goes on (${layout})`, { ...LIMIT, skip: NO_CASE_APART !== false ? NO_CASE_APART : NO_LINKS }, async () => {
      const c = await samples[layout].c.copy();
      const own = newPath('own');
      mkdirSync(own);
      for (const e of EXPECTED[layout]) symlinkSync(own, placeOf(c, e).other);
      for (const how of ASKED) {
        const { code, event } = await checked(c, how, 'own links');
        assert.deepEqual([code, Object.hasOwn(event, 'notReal')], [0, false], JSON.stringify(event));
      }
      if (layout === 'ocfl') assert.equal((await said(['case', 'note', c.dir, '--note', 'afterwards'], { env: c.env })).code, 0);
      assert.equal(readlinkSync(placeOf(c, EXPECTED[layout][0] as Expected).other), own);
    });
  }
});
