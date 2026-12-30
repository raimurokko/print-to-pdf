/**
 * What: Tests that a statement of the case's signature or a further
 *   time-stamp of the log that is no real file is named by whoever reads it,
 *   also if the search for such entries has found nothing.
 *   The same goes for a statement that can no longer be read when it is its
 *   turn, although it could be when the storage was checked. And it goes for
 *   the folder itself, if something else lies in its place.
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
import { basename, dirname, join, sep } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { type Lang, LANGS, PASSED, type Said, said } from './support/checksaid.ts';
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

/**
 * What: Does some work while every entry below a folder that cannot be
 *   reached is "not there", as Windows calls it if a file lies in the place
 *   of the folder; elsewhere the system says "not a folder". With "locked"
 *   nothing below is there, and looking at the folder itself fails, too.
 * Why: "Not there" may stay unsaid for a time-stamp, so the reader must find
 *   out by itself whether the folder is a real one. This is tried on every
 *   system, not only on Windows.
 * Security/quality: What can be reached is answered truly. The caller learns
 *   how often an entry below, and the folder itself, was refused, so a test
 *   whose reader is never met cannot pass. Put back whatever happens.
 */
async function notThereBelow<T>(folder: string, work: () => Promise<T>, locked = false): Promise<{ readonly result: T; readonly below: number; readonly itself: number }> {
  const { open, lstat } = promises;
  let below = 0;
  let itself = 0;
  const failed = (code: string): Error => Object.assign(new Error(`${code}: made by the test`), { code });
  const asked = async <R>(path: string, real: () => Promise<R>): Promise<R> => {
    if (locked && path === folder) {
      itself += 1;
      throw failed('EIO');
    }
    if (!path.startsWith(`${folder}${sep}`)) return real();
    if (locked) {
      below += 1;
      throw failed('ENOENT');
    }
    return real().catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOTDIR' && error.code !== 'ENOENT') throw error;
      below += 1;
      throw failed('ENOENT');
    });
  };
  promises.open = ((...args: Parameters<typeof open>) => asked(String(args[0]), () => open(...args))) as typeof open;
  promises.lstat = ((...args: Parameters<typeof lstat>) => asked(String(args[0]), () => lstat(...args))) as typeof lstat;
  syncBuiltinESMExports();
  try {
    return { result: await work(), below, itself };
  } finally {
    Object.assign(promises, { open, lstat });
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
      // The folder may be judged before anything in it is asked for.
      await notThereBelow(folder, () => named(c, [folder], alone));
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

  for (const [what, gone] of [['all others of a whole case', undefined], ['this one', 'case-log/1.2.tsr'], ['the whole folder', 'case-log']] as const) {
    it(`is not missed if it is not there: ${what}`, LIMIT, async () => {
      const c = await samples.folder.c.copy();
      if (gone !== undefined) rmSync(c.path(gone), { recursive: true });
      const folder = c.path('case-log');
      for (const alone of [true, false]) {
        const ask = async (json: boolean): Promise<Said> => {
          const work = (): Promise<Said> => said(['case', 'check', c.dir], { json });
          return alone ? withoutSearch(work) : work();
        };
        const plain = await ask(false);
        const other = await notThereBelow(folder, () => ask(false));
        assert.ok(other.below > 0, 'a time-stamp that is not there was asked for');
        assert.equal(other.result.text, plain.text, 'the same is said');
        assert.equal(plain.code, 0, plain.text);
        assert.match(plain.text, PASSED);
        assert.ok(!plain.text.includes(folder), plain.text);
        for (const r of [await ask(true), (await notThereBelow(folder, () => ask(true))).result]) {
          const event = eventOf(r);
          assert.deepEqual([r.code, event['ok'], Object.hasOwn(event, 'notReal'), Object.hasOwn(event, 'unreadable')], [0, true, false, false], r.text);
        }
      }
    });
  }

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

  it('is named by its folder, once, if that is a file and the system says that nothing is there', LIMIT, async () => {
    for (const alone of [true, false]) {
      const c = await samples.folder.c.copy();
      const folder = c.path('case-log');
      renameSync(folder, newPath('away'));
      writeFileSync(folder, 'x');
      const { below } = await notThereBelow(folder, () => named(c, [folder], alone));
      assert.ok(below > 0, 'a time-stamp was asked for');
    }
  });

  for (const target of ['nowhere', 'the moved original'] as const) {
    it(`is named by its folder, once, if that is a link to ${target}`, { ...LIMIT, skip: NO_LINKS }, async () => {
      // Most lines of the sample have no time-stamp, so some are not there
      // behind the link either.
      for (const alone of [true, false]) {
        const c = await samples.folder.c.copy();
        const folder = c.path('case-log');
        const away = newPath('away');
        renameSync(folder, away);
        symlinkSync(target === 'nowhere' ? newPath('nowhere') : away, folder, 'dir');
        await named(c, [folder], alone);
      }
    });
  }

  it('is called unreadable by its folder, once, if nobody can look at that', LIMIT, async () => {
    for (const alone of [true, false]) {
      const c = await samples.folder.c.copy();
      const folder = c.path('case-log');
      const ask = async (how: { json?: boolean; lang?: Lang }): Promise<Said> => {
        const work = (): Promise<Said> => said(['case', 'check', c.dir], how);
        const { result, below, itself } = await notThereBelow(folder, () => (alone ? withoutSearch(work) : work()), true);
        assert.ok(below > 0 && itself > 0, 'a time-stamp was asked for, and then the folder');
        return result;
      };
      const json = await ask({ json: true });
      const event = eventOf(json);
      assert.deepEqual([json.code, event['ok'], event['unreadable'], Object.hasOwn(event, 'notReal')], [1, false, [folder], false], json.text);
      for (const lang of LANGS) {
        const r = await ask({ lang });
        assert.equal(r.code, 1, r.text);
        assert.doesNotMatch(r.text, PASSED);
        assert.equal(r.text.split(folder).length, 2, `the folder is there once: ${r.text}`);
      }
      assert.equal((await said(['case', 'check', c.dir])).code, 0, 'whole once it can be looked at');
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
