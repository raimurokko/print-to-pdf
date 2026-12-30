/**
 * What: Tests that a statement of the case's signature or a further
 *   time-stamp of the log that is no real file is named by whoever reads it,
 *   also if the search for such entries has found nothing.
 *   The same goes for a statement that can no longer be read when it is its
 *   turn, although it could be when the storage was checked.
 * Why: The search runs before the files are read and can miss an entry: the
 *   drive may show another name, or the entry is exchanged in between. If the
 *   reader then keeps quiet, a case passes whose signature nobody checked.
 * Security/quality: The search is made blind in this process only: a list of
 *   a folder is empty, and an entry is "not there", if the search asks; all
 *   others get the true answer. Each test first shows that the search is
 *   blind. The same entry must be named once, not twice, if both find it.
 *   No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, promises, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { LANGS, PASSED, said } from './support/checksaid.ts';
import { entriesOf, eventOf, sampleCase, type Sample, saysNotReal } from './support/notreal.ts';
import { type Layout, LAYOUTS, newPath, NO_LINKS, NO_LOCKING, removeAll, type TestCase } from './support/signing.ts';

const { notRealEntries } = await import('../src/caseentries.ts');

/** Longest time for one test. */
const LIMIT = { timeout: 600_000 } as const;

const samples = {} as Record<Layout, Sample>;
before(async () => {
  for (const layout of LAYOUTS) samples[layout] = await sampleCase(layout, true);
}, LIMIT);
after(removeAll);

/**
 * What: Does some work while the search for entries that are not real sees
 *   nothing but case.json.
 * Why: Only then it shows what the readers do by themselves.
 * Security/quality: Who asks is told by the call stack, so the readers see
 *   the disk as it is. The functions of Node are put back whatever happens.
 */
async function withoutSearch<T>(work: () => Promise<T>): Promise<T> {
  const { readdir, lstat } = promises;
  const limit = Error.stackTraceLimit;
  const asksTheSearch = (): boolean => (new Error('who asks').stack ?? '').includes('caseentries.ts');
  Error.stackTraceLimit = 50;
  promises.readdir = ((...args: Parameters<typeof readdir>) => (asksTheSearch() ? Promise.resolve([]) : readdir(...args))) as typeof readdir;
  promises.lstat = ((...args: Parameters<typeof lstat>) => (basename(String(args[0])) !== 'case.json' && asksTheSearch() ? Promise.reject(Object.assign(new Error('ENOENT: hidden by the test'), { code: 'ENOENT' })) : lstat(...args))) as typeof lstat;
  syncBuiltinESMExports();
  try {
    return await work();
  } finally {
    Object.assign(promises, { readdir, lstat });
    Error.stackTraceLimit = limit;
    syncBuiltinESMExports();
  }
}

/** Ways to put something wrong in the place of a file; none leaves the real one there. */
const WRONG: Readonly<Record<string, { readonly make: (path: string) => void; readonly skip: string | false }>> = {
  'a link to the moved original': {
    make: (p) => {
      const away = newPath('away');
      renameSync(p, away);
      symlinkSync(away, p);
    },
    skip: NO_LINKS,
  },
  'a link that leads nowhere': {
    make: (p) => {
      rmSync(p, { force: true });
      symlinkSync(newPath('nowhere'), p);
    },
    skip: NO_LINKS,
  },
  'a folder': {
    make: (p) => {
      rmSync(p, { force: true });
      mkdirSync(p);
    },
    skip: false,
  },
};

/** The path of a statement on the disk (test helper). */
function statementOf(c: TestCase, n: number): string {
  const found = entriesOf(c.dir).filter((x) => x === `signatures/${n}.json` || x.endsWith(`/content/signatures/${n}.json`));
  assert.equal(found.length, 1);
  return join(c.dir, ...(found[0] as string).split('/'));
}

/**
 * What: Shows that the check fails and names exactly these entries as not
 *   real, each once, as JSON and in both languages.
 * Why: The same is asked with and without the search.
 * Security/quality: "alone" hides them from the search, and shows first that
 *   it is blind; "finds" is what it must find otherwise.
 */
async function named(c: TestCase, paths: readonly string[], alone: boolean, finds: readonly string[] = paths): Promise<void> {
  const ask = async (): Promise<void> => {
    assert.deepEqual([...(await notRealEntries(c.dir))].sort(), alone ? [] : [...finds].sort(), 'what the search finds');
    const json = await said(['case', 'check', c.dir], { json: true });
    const event = eventOf(json);
    assert.deepEqual([json.code, event['ok']], [1, false], json.text);
    assert.deepEqual([...((event['notReal'] ?? []) as string[])].sort(), [...paths].sort(), 'the entries that are not real');
    assert.equal(Object.hasOwn(event, 'unreadable'), false, `nothing is called unreadable: ${JSON.stringify(event['unreadable'])}`);
    for (const lang of LANGS) {
      const r = await said(['case', 'check', c.dir], { lang });
      assert.equal(r.code, 1, r.text);
      assert.doesNotMatch(r.text, PASSED);
      saysNotReal(r.text, lang, paths);
    }
  };
  await (alone ? withoutSearch(ask) : ask());
}

describe('a case with nothing wrong in it', () => {
  for (const layout of LAYOUTS) {
    it(`passes also without the search (${layout})`, LIMIT, async () => {
      const { c } = samples[layout];
      const r = await withoutSearch(() => said(['case', 'check', c.dir], { json: true }));
      assert.equal(r.code, 0, r.text);
      assert.equal(Object.hasOwn(eventOf(r), 'notReal'), false);
    });
  }
});

describe('a statement of the signature that is no real file', () => {
  for (const layout of LAYOUTS) for (const [what, { make, skip }] of Object.entries(WRONG)) {
    for (const which of [[1], [4], [1, 4]] as const) for (const alone of [true, false]) {
      it(`fails the check and is named once, ${alone ? 'without' : 'with'} the search: ${what} for ${which.join(' and ')} (${layout})`, { ...LIMIT, skip }, async () => {
        const c = await samples[layout].c.copy();
        const paths = which.map((n) => statementOf(c, n));
        for (const p of paths) make(p);
        // Below the content of the storage the search does not judge folders;
        // there the reader is the only one to name one.
        await named(c, paths, alone, layout === 'ocfl' && what === 'a folder' ? [] : paths);
      });
    }
  }

  it('is named by its folder, if that is a file', LIMIT, async () => {
    for (const alone of [true, false]) {
      const c = await samples.folder.c.copy();
      const folder = c.path('signatures');
      renameSync(folder, newPath('away'));
      writeFileSync(folder, 'x');
      await named(c, [folder], alone);
    }
  });

  it('is named by its folder, if that is a link', { ...LIMIT, skip: NO_LINKS }, async () => {
    for (const alone of [true, false]) for (const target of ['the moved original', 'nowhere']) {
      const c = await samples.folder.c.copy();
      const folder = c.path('signatures');
      const away = newPath('away');
      renameSync(folder, away);
      symlinkSync(target === 'nowhere' ? newPath('nowhere') : away, folder, 'dir');
      await named(c, [folder], alone);
    }
  });
});

/**
 * What: Does some work while a file cannot be read, always or only by the
 *   check of the signature.
 * Why: A drive can fail between two reads of one file. Rights alone cannot
 *   show that, as they are the same for every read.
 * Security/quality: Only opening this one path fails. Who opens it is told by
 *   the call stack, and the caller learns how often it failed, so a test
 *   whose reader is never met cannot pass. Put back whatever happens.
 */
async function failing<T>(path: string, who: 'all' | 'the check of the signature', work: () => Promise<T>): Promise<{ readonly result: T; readonly failed: number }> {
  const { open } = promises;
  const limit = Error.stackTraceLimit;
  let failed = 0;
  Error.stackTraceLimit = 50;
  promises.open = ((...args: Parameters<typeof open>) => {
    if (String(args[0]) !== path || (who !== 'all' && !(new Error('who asks').stack ?? '').includes('checkPlainSignatures'))) return open(...args);
    failed += 1;
    return Promise.reject(Object.assign(new Error('EIO: i/o error, made by the test'), { code: 'EIO' }));
  }) as typeof open;
  syncBuiltinESMExports();
  try {
    return { result: await work(), failed };
  } finally {
    promises.open = open;
    Error.stackTraceLimit = limit;
    syncBuiltinESMExports();
  }
}

describe('a statement of the signature that cannot be read', () => {
  for (const layout of LAYOUTS) for (const n of [1, 4]) for (const who of ['all', 'the check of the signature'] as const) {
    it(`fails the check and is named once: statement ${n}, by ${who} (${layout})`, LIMIT, async () => {
      const c = await samples[layout].c.copy();
      const path = statementOf(c, n);
      const json = await failing(path, who, () => said(['case', 'check', c.dir], { json: true }));
      assert.ok(json.failed > 0, 'somebody tried to read it');
      const event = eventOf(json.result);
      assert.deepEqual([json.result.code, event['ok'], Object.hasOwn(event, 'notReal')], [1, false, false], json.result.text);
      // Each list of findings may hold it, but none twice.
      const lists = [event['unreadable'] ?? [], (event['storage'] as { problems?: unknown } | undefined)?.problems ?? []] as unknown as ReadonlyArray<readonly string[]>;
      const times = lists.map((l) => l.filter((p) => p.includes(path)).length);
      assert.ok(Math.max(...times) === 1, `named once in a list: ${JSON.stringify(lists)}`);
      for (const lang of LANGS) {
        const { result: r } = await failing(path, who, () => said(['case', 'check', c.dir], { lang }));
        assert.equal(r.code, 1, r.text);
        assert.doesNotMatch(r.text, PASSED);
        assert.equal(r.text.split(path).length, 2, `the path is there once: ${r.text}`);
      }
      assert.equal((await said(['case', 'check', c.dir])).code, 0, 'whole once it can be read');
    });
  }
});

describe('a time-stamp of the log that is no real file, in the older layout', () => {
  /** The further stamp of the sample, and the main one of a line that has none. */
  const STAMPS = ['1.2.tsr', '2.tsr'] as const;

  it('is not missed if there is none', LIMIT, async () => {
    const c = await samples.folder.c.copy();
    rmSync(c.path('case-log'), { recursive: true });
    for (const alone of [true, false]) {
      const ask = (): Promise<{ code: number; text: string }> => said(['case', 'check', c.dir]);
      const r = await (alone ? withoutSearch(ask) : ask());
      assert.equal(r.code, 0, r.text);
      assert.ok(!r.text.includes(c.path('case-log')), r.text);
    }
  });

  for (const [what, { make, skip }] of Object.entries(WRONG)) for (const name of STAMPS) for (const alone of [true, false]) {
    if (name === '2.tsr' && what === 'a link to the moved original') continue;
    it(`fails the check and is named once, ${alone ? 'without' : 'with'} the search: ${what} for ${name}`, { ...LIMIT, skip }, async () => {
      const c = await samples.folder.c.copy();
      const path = c.path(`case-log/${name}`);
      make(path);
      await named(c, [path], alone);
    });
  }

  it('is named by its folder, once, if that is a file', LIMIT, async () => {
    for (const alone of [true, false]) {
      const c = await samples.folder.c.copy();
      const folder = c.path('case-log');
      renameSync(folder, newPath('away'));
      writeFileSync(folder, 'x');
      await named(c, [folder], alone);
    }
  });

  for (const [what, entry] of [['the stamp', 'case-log/1.2.tsr'], ['the whole folder', 'case-log']] as const) {
    it(`is called unreadable, once, if it cannot be read: ${what}`, { ...LIMIT, skip: NO_LOCKING }, async () => {
      const c = await samples.folder.c.copy();
      const path = c.path(entry);
      const { mode } = statSync(path);
      chmodSync(path, 0);
      try {
        const json = await said(['case', 'check', c.dir], { json: true });
        const event = eventOf(json);
        assert.deepEqual([json.code, event['ok'], event['unreadable'], Object.hasOwn(event, 'notReal')], [1, false, [path], false], json.text);
        for (const lang of LANGS) {
          const r = await said(['case', 'check', c.dir], { lang });
          assert.equal(r.code, 1, r.text);
          assert.doesNotMatch(r.text, PASSED);
          assert.equal(r.text.split(`${path}`).length, 2, `the path is there once: ${r.text}`);
          assert.ok(!r.text.includes(join(dirname(path), basename(path), '1.')), 'and no file in a locked folder');
        }
      } finally {
        chmodSync(path, mode & 0o777);
      }
      assert.equal((await said(['case', 'check', c.dir])).code, 0, 'whole once it can be read');
    });
  }
});
