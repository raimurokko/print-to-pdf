/**
 * What: Tests that "case encrypt" encrypts exactly the state it checked, in
 *   both layouts: a case that changes meanwhile is refused, and one that is
 *   exchanged and put back never gets the exchanged state encrypted. Also
 *   that the private plain copy is always removed.
 * Why: The encrypted case is signed anew; what nobody checked must never
 *   get under that signature.
 * Security/quality: Temporary folders and a test configuration folder only;
 *   no network (time-stamps are off).
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { appendFile, chmod, constants, cp, mkdir, mkdtemp, open, readdir, readFile, rm, stat, symlink, truncate, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { after, before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, CaseError, initCase, removeOrNote } from '../src/case.ts';
import { copyCase, type CreateFile, isUnchanged, sameContent } from '../src/casecopy.ts';
import { CryptError } from '../src/caseformat.ts';
import { importCapture, importLegacyCase, initOcflCase, materialiseCase, ocflRemoveOrNote } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';
import { encryptWith, exchange, openedLines, PP, useOwnTemp } from './support/encryptswap.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
let env: NodeJS.ProcessEnv = {};
const restoreTemp = useOwnTemp();

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-enccopy-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), PP };
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
  await restoreTemp();
});

/** Saves one capture with the real writer (test helper). */
async function capture(out: string): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 16, 9, 0, 1));
  const url = 'https://example.com/1';
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, 3), sha256: '', suggestedName: 'p.pdf', baseName: 'Seite', url, finalUrl: url,
    title: 'Seite Hafen', retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, 3), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: 'Seite', retrievedAt: date, offsetMinutes: 60 }),
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** Whether a path exists (test helper). */
const exists = (path: string): Promise<boolean> => stat(path).then(() => true, () => false);

const LAYOUTS = {
  folder: { init: initCase, note: removeOrNote },
  ocfl: { init: initOcflCase, note: ocflRemoveOrNote },
} as const;
const POINTS = ['encrypt-copied', 'encrypt-checked', 'encrypt-written'] as const;

/** Checks that a run was refused as "changed meanwhile" and wrote nothing (test helper). */
async function changed(r: Awaited<ReturnType<typeof encryptWith>>, target: string, what: string): Promise<void> {
  assert.notEqual(r.code, 0, what);
  assert.match(r.text, /The case changed while it was being checked\. Nothing was encrypted\. Please try again\./u, what);
  assert.equal(await exists(target), false, `${what}: nothing was encrypted`);
}

for (const layout of ['folder', 'ocfl'] as const) {
  const { init, note } = LAYOUTS[layout];
  describe(`the case that is encrypted (${layout})`, () => {
    it('is refused when a line is added at any step', async () => {
      for (const point of POINTS) {
        const d = join(root, `line-${layout}-${point}`);
        const target = `${d}-locked`;
        await init(d, { env });
        const r = await encryptWith(d, target, env, { [point]: () => note(d, 'note', { note: 'added meanwhile' }) });
        await changed(r, target, point);
        assert.equal(r.reached.at(-1), 'encrypt-written', 'the copy itself is fine');
      }
      // The same in German, with no English words in it.
      const d = join(root, `line-${layout}-de`);
      await init(d, { env });
      const de = await encryptWith(d, `${d}-locked`, env, { 'encrypt-checked': () => note(d, 'note', { note: 'noch eine' }) }, [], 'de');
      assert.notEqual(de.code, 0);
      assert.match(de.text, /Die Akte wurde während des Prüfens geändert\. Nichts wurde verschlüsselt\. Bitte erneut versuchen\./u);
      assert.doesNotMatch(de.text, /changed|signiert/u);
    });

    it('is the checked one, also when another state with equal version names is put there and taken away', async () => {
      const d = join(root, `swap-${layout}`);
      await init(d, { env });
      const other = `${d}-other`;
      await cp(d, other, { recursive: true });
      await note(d, 'note', { note: 'the real line' });
      await note(other, 'note', { note: 'the other line' });
      assert.deepEqual(await names(other), await names(d), 'only the contents differ');
      for (const [n, from] of POINTS.entries()) {
        // Put there and left there: refused.
        const left = `${d}-left-${n}`;
        await changed(await encryptWith(d, left, env, { [from]: () => exchange(d, other) }), left, `left at ${from}`);
        await exchange(d, other);
      }
      // Put there and taken away again: the checked state is encrypted.
      const locked = `${d}-locked`;
      // So it is when the other state comes only once the locking begins.
      const r = await encryptWith(d, locked, env, { 'encrypt-copied': () => exchange(d, other), 'encrypt-written': () => exchange(d, other), 'encrypt-locking': () => exchange(d, other) });
      assert.equal(r.code, 0, r.text);
      const lines = await openedLines(locked, `${d}-open`);
      assert.ok(lines.some((l) => l.includes('the real line')));
      assert.ok(!lines.some((l) => l.includes('the other line')));
    });

    it('is refused when it changes its layout meanwhile', async () => {
      const d = join(root, `layout-${layout}`);
      await init(d, { env });
      const twin = `${d}-twin`;
      if (layout === 'folder') await importLegacyCase(d, twin, { env: { PRINT_TO_PDF_CONFIG_DIR: join(root, 'elsewhere') } });
      else await materialiseCase(d, twin);
      for (const point of POINTS) {
        const target = `${d}-${point}`;
        await changed(await encryptWith(d, target, env, { [point]: () => exchange(d, twin) }), target, point);
        await exchange(d, twin);
      }
    });

    it('is refused when a capture in it changes meanwhile', async () => {
      const d = join(root, `capture-${layout}`);
      await init(d, { env });
      const loose = await capture(join(root, `capture-${layout}-loose`));
      if (layout === 'folder') await addToCase(d, loose);
      else await importCapture(d, loose, { copied: true });
      const file = join(d, (await names(d)).find((n) => n.endsWith('.pdf')) as string);
      const good = await readFile(file);
      for (const point of POINTS) {
        const target = `${d}-${point}`;
        await changed(await encryptWith(d, target, env, { [point]: () => writeFile(file, Uint8Array.of(9, 9, 9)) }), target, point);
        await writeFile(file, good);
      }
      // Damaged from the start it is not "changed": the case is named as not intact.
      await writeFile(file, Uint8Array.of(9, 9, 9));
      const r = await encryptWith(d, `${d}-bad`, env, {});
      assert.notEqual(r.code, 0);
      assert.doesNotMatch(r.text, /changed while/u);
      assert.match(r.text, /not intact|not match|changed/u);
      assert.doesNotMatch(r.text, /ptp-case-/u, 'the temporary copy is not named');
    });

    it('is named in an error about its private copy', async () => {
      const d = join(root, `gone-${layout}`);
      await init(d, { env });
      const r = await encryptWith(d, `${d}-locked`, env, { 'encrypt-locking': (copy) => rm(layout === 'folder' ? copy : join(copy, '..', 'case'), { recursive: true }) });
      assert.notEqual(r.code, 0);
      assert.ok(r.text.includes(d), r.text);
      assert.doesNotMatch(r.text, /ptp-case-/u);
      assert.equal(await exists(`${d}-locked`), false);
    });

    it('asks to try again when the copy was torn by a write', async () => {
      const d = join(root, `torn-${layout}`);
      await init(d, { env });
      const target = `${d}-locked`;
      const r = await encryptWith(d, target, env, {
        'encrypt-copied': async (copy) => {
          const log = (await names(copy)).find((n) => n.endsWith('case-log.jsonl') || /log\/1\.jsonl$/u.test(n)) as string;
          await appendFile(join(copy, log), 'half a li');
        },
      });
      await changed(r, target, 'torn');
      assert.ok(!r.reached.includes('encrypt-checked'), 'found by the check');
    });
  });
}

/** Every file and folder below a folder, as sorted relative names (test helper). */
async function names(dir: string): Promise<string[]> {
  return (await readdir(dir, { recursive: true })).map((n) => n.replaceAll('\\', '/')).sort();
}

/** Waits for a step that a pipe could hold up; ends the waiting after 5 seconds (test helper). */
async function inTime<T>(step: Promise<T>, pipe: string): Promise<T> {
  let late = false;
  const timer = setTimeout(() => {
    late = true;
    // Someone who writes ends the waiting for one.
    void open(pipe, constants.O_RDWR | constants.O_NONBLOCK).then((h) => h.close(), () => undefined);
  }, 5000);
  try {
    return await step;
  } finally {
    clearTimeout(timer);
    assert.equal(late, false, 'waited for a pipe');
  }
}

describe('the private copy of a case', () => {
  it('is readable only by the user', { skip: process.platform === 'win32' }, async () => {
    const d = join(root, 'modes');
    await initOcflCase(d, { env });
    let looked = 0;
    await encryptWith(d, join(root, 'modes-locked'), env, {
      'encrypt-copied': async (copy) => {
        for (const n of ['', '..', ...(await names(copy))]) {
          const s = await stat(join(copy, n));
          assert.equal(s.mode & 0o777, s.isDirectory() ? 0o700 : 0o600, n);
          looked += 1;
        }
        throw new Error('seen enough');
      },
    });
    assert.ok(looked > 5);
  });

  it('holds what belongs to the case and nothing next to it', async () => {
    const d = join(root, 'beside');
    await initOcflCase(d, { env });
    await writeFile(join(d, 'case-report_1.pdf'), 'x');
    await mkdir(join(d, '.Spotlight-V100'));
    const copy = join(root, 'beside-copy');
    assert.deepEqual(await copyCase(d, copy), { ocfl: true });
    assert.deepEqual((await readdir(copy)).sort(), ['case.json', 'ocfl']);
    // A report made meanwhile is no change of the case; a selector list is.
    await writeFile(join(d, 'case-report_2.pdf'), 'x');
    assert.equal(await isUnchanged(d, copy, true), true);
    await writeFile(join(d, 'selectors.json'), '{}');
    assert.equal(await isUnchanged(d, copy, true), false);
    // The folder layout: system files are no change, everything else is.
    const f = join(root, 'beside-folder');
    await initCase(f, {});
    await mkdir(join(f, '.Spotlight-V100'));
    const second = join(root, 'beside-folder-copy');
    assert.deepEqual(await copyCase(f, second), { ocfl: false });
    assert.ok(!(await readdir(second)).includes('.Spotlight-V100'));
    await writeFile(join(f, '.DS_Store'), 'x');
    assert.equal(await isUnchanged(f, second, false), true);
    await writeFile(join(f, '._x'), 'x');
    assert.equal(await isUnchanged(f, second, false), true, 'a side file macOS makes');
    await writeFile(join(f, '.incomplete'), '');
    assert.equal(await isUnchanged(f, second, false), false, 'other hidden files count');
    await rm(join(f, '.incomplete'));
    assert.equal(await isUnchanged(f, second, false), true);
    const info = await readFile(join(f, 'case.json'));
    await appendFile(join(f, 'case.json'), ' ');
    assert.equal(await isUnchanged(f, second, false), false, 'case.json counts, too');
    await writeFile(join(f, 'case.json'), info);
    await mkdir(join(f, 'more'));
    assert.equal(await isUnchanged(f, second, false), false);
    await rm(f, { recursive: true });
    assert.equal(await isUnchanged(f, second, false), false, 'a case that is gone counts as changed');
  });

  it('is refused for a link inside the case', { skip: process.platform === 'win32' }, async () => {
    const outside = join(root, 'outside.txt');
    await writeFile(outside, 'x');
    for (const [n, make] of [initCase, initOcflCase].entries()) {
      const d = join(root, `link-${n}`);
      await make(d, { env });
      const at = n === 0 ? 'linked.txt' : 'ocfl/linked.txt';
      await symlink(outside, join(d, at));
      await assert.rejects(copyCase(d, `${d}-copy`), (e: unknown) => e instanceof CaseError && e.reason === 'special-file' && e.message === at);
      // One among the case's own files is named before the copy is made.
      const r = await encryptWith(d, `${d}-locked`, env, {});
      assert.notEqual(r.code, 0);
      assert.ok(r.text.includes(n === 0 ? `The case holds a link or a special file: ${at}. ` : `There must be a real file or folder of the case here. But there is something else, for example a link, or a folder in place of a file: ${join(d, at)}. `), r.text);
      const de = await encryptWith(d, `${d}-locked`, env, {}, [], 'de');
      assert.ok(de.text.includes(n === 0 ? `In der Akte liegt ein Link oder eine besondere Datei: ${at}. ` : `Dort liegt aber etwas anderes, zum Beispiel ein Link oder ein Ordner statt einer Datei: ${join(d, at)}. `), de.text);
      await unlink(join(d, at));
    }
  });

  it('asks the opened file what it is, so nothing put in its place is read or waited for', { skip: process.platform === 'win32' }, async () => {
    const d = join(root, 'pipe');
    await initCase(d, {});
    await writeFile(join(d, 'z.txt'), 'x');
    const swap = async (kind: 'pipe' | 'link'): Promise<void> => {
      await rm(join(d, 'z.txt'));
      if (kind === 'pipe') await promisify(execFile)('mkfifo', [join(d, 'z.txt')]);
      else await symlink(join(d, 'case.json'), join(d, 'z.txt'));
    };
    for (const kind of ['pipe', 'link'] as const) {
      await rm(join(d, 'z.txt'));
      await writeFile(join(d, 'z.txt'), 'x');
      // The files were listed already; the swap comes when this one's turn is.
      const create: CreateFile = async (path) => {
        if (path.endsWith('z.txt')) await swap(kind);
        return open(path, 'wx', 0o600);
      };
      await assert.rejects(inTime(copyCase(d, `${d}-${kind}`, create), join(d, 'z.txt')), (e: unknown) => e instanceof CaseError && e.reason === 'special-file' && e.message === 'z.txt', kind);
      // The same when the case is compared with its copy.
      const copy = `${d}-${kind}-other`;
      await mkdir(copy);
      await writeFile(join(copy, 'z.txt'), 'x');
      await assert.rejects(inTime(sameContent(d, copy, 'z.txt'), join(d, 'z.txt')), (e: unknown) => e instanceof CaseError && e.reason === 'special-file', kind);
    }
  });

  it('is compared block by block, whatever the size', async () => {
    const [a, b] = [join(root, 'big-a'), join(root, 'big-b')];
    for (const dir of [a, b]) await mkdir(dir);
    const bytes = Buffer.alloc(3 * 1024 * 1024 + 5, 7);
    for (const dir of [a, b]) await writeFile(join(dir, 'f'), bytes);
    assert.equal(await sameContent(a, b, 'f'), true);
    for (const at of [0, 2 * 1024 * 1024, bytes.length - 1]) {
      const other = Buffer.from(bytes);
      other[at] = 8;
      await writeFile(join(b, 'f'), other);
      assert.equal(await sameContent(a, b, 'f'), false, `byte ${at}`);
    }
    await writeFile(join(b, 'f'), bytes.subarray(1));
    assert.equal(await sameContent(a, b, 'f'), false);
    // Beyond what can be read at once; the file has a hole and takes no space.
    if (process.platform === 'win32') return;
    for (const dir of [a, b]) await truncate(join(dir, 'f'), 0);
    for (const dir of [a, b]) await truncate(join(dir, 'f'), 2 ** 31 + 1);
    assert.equal(await sameContent(a, b, 'f'), true);
  });

  it('is copied in full when a file is larger than one block', async () => {
    const bytes = Buffer.alloc(3 * 1024 * 1024 + 5, 7);
    for (const [layout, make, rel] of [['folder', initCase, 'big.bin'], ['ocfl', initOcflCase, 'ocfl/big.bin']] as const) {
      const d = join(root, `blocks-${layout}`);
      await make(d, { env });
      await writeFile(join(d, rel), bytes);
      const { ocfl } = await copyCase(d, `${d}-copy`);
      assert.equal(ocfl, layout === 'ocfl');
      assert.ok(bytes.equals(await readFile(join(`${d}-copy`, rel))), layout);
      assert.equal(await isUnchanged(d, `${d}-copy`, ocfl), true, layout);
    }
  });

  it('names a file that cannot be read, not a change', { skip: process.platform === 'win32' || process.getuid?.() === 0 }, async () => {
    for (const [layout, make] of Object.entries({ folder: initCase, ocfl: initOcflCase })) {
      const d = join(root, `unread-${layout}`);
      await make(d, { env });
      const file = join(d, layout === 'folder' ? 'case-log.jsonl' : 'case.json');
      const r = await encryptWith(d, `${d}-locked`, env, { 'encrypt-written': () => chmod(file, 0) });
      await chmod(file, 0o600);
      assert.notEqual(r.code, 0);
      assert.match(r.text, /EACCES/u);
      assert.ok(r.text.includes(file), r.text);
      assert.doesNotMatch(r.text, /changed while/u);
      assert.equal(await exists(`${d}-locked`), false);
      // Refused for another reason before: that reason is named.
      const first = await encryptWith(d, `${d}-locked`, env, { 'encrypt-copied': () => chmod(file, 0) }, ['--case-fingerprint', 'ptp-fp1-none']);
      await chmod(file, 0o600);
      assert.match(first.text, /has no signing key/u);
      assert.doesNotMatch(first.text, /EACCES/u);
    }
  });

  it('says so when the folder for temporary files is full', async () => {
    const full = (): Promise<never> => Promise.reject(Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' }));
    const places: [string, NonNullable<Parameters<typeof encryptWith>[6]>, Parameters<typeof encryptWith>[3]][] = [
      ['making a file', full, {}],
      ['writing', async (path) => {
        const handle = await open(path, 'wx', 0o600);
        return { writeFile: full, close: () => handle.close() };
      }, {}],
      ['writing the case out', (path) => open(path, 'wx', 0o600), { 'encrypt-checked': full }],
    ];
    for (const [layout, make] of Object.entries({ folder: initCase, ocfl: initOcflCase })) {
      const d = join(root, `full-${layout}`);
      await make(d, { env });
      for (const [what, create, at] of places) {
        const r = await encryptWith(d, `${d}-locked`, env, at, [], 'en', create);
        assert.notEqual(r.code, 0, what);
        assert.ok(r.text.includes(`The folder for temporary files is full or cannot be written: ${tmpdir()} (ENOSPC). Nothing was encrypted.`), `${what}: ${r.text}`);
        assert.equal(await exists(`${d}-locked`), false);
      }
      const de = await encryptWith(d, `${d}-locked`, env, {}, [], 'de', full);
      assert.ok(de.text.includes(`Der Ordner für temporäre Dateien ist voll oder lässt sich nicht beschreiben: ${tmpdir()} (ENOSPC). Nichts wurde verschlüsselt.`), de.text);
      // A folder for temporary files that is not there.
      const missing = join(root, 'no-such-folder');
      const saved = tmpdir();
      const names = ['TMPDIR', 'TMP', 'TEMP'];
      for (const n of names) process.env[n] = missing;
      const err: string[] = [];
      const code = await run(['case', 'encrypt', d, `${d}-locked`, '--passphrase', 'env:PP', '--lang', 'en', '--no-timestamp', '--no-device'], env, { out: () => undefined, err: (t) => err.push(t) });
      for (const n of names) process.env[n] = saved;
      assert.notEqual(code, 0);
      assert.ok(err.join('\n').includes(`cannot be written: ${missing} (ENOENT)`), err.join('\n'));
    }
  });

  it('leaves a full target drive its own message', async () => {
    const d = join(root, 'full-target');
    await initCase(d, {});
    const r = await encryptWith(d, `${d}-locked`, env, { 'encrypt-locking': () => Promise.reject(Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })) });
    assert.match(r.text, /ENOSPC/u);
    assert.doesNotMatch(r.text, /temporary files/u);
  });

  it('is not named in an error, whatever signs the name of the case has', async () => {
    const d = join(root, 'd$&x', "Case $$1 $' $`");
    await mkdir(join(root, 'd$&x'));
    await initCase(d, {});
    const r = await encryptWith(d, `${d}-locked`, env, { 'encrypt-locking': (copy) => rm(copy, { recursive: true }) });
    assert.notEqual(r.code, 0);
    assert.ok(r.text.includes(join(d, 'case.json')), r.text);
    assert.doesNotMatch(r.text, /ptp-case-/u);
  });

  it('counts a case that vanishes while it is copied as changed', async () => {
    await assert.rejects(copyCase(join(root, 'nowhere'), join(root, 'nowhere-copy')), (e: unknown) => e instanceof CryptError && e.reason === 'changed-meanwhile');
  });
});
