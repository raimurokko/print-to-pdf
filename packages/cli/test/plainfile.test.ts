/**
 * What: Tests the function that reads ordinary files only, and that commands
 *   on a case come to an end when a named pipe lies in the place of a file of
 *   the storage, also of a version whose saving was cut short.
 * Why: Reading a pipe that nobody writes to waits for ever, so whoever can
 *   write into a case could hold every command on it. A link would take
 *   bytes from outside the case for its own.
 * Security/quality: Whatever could wait runs in a process of its own with a
 *   time limit, and only that process is ended. Pipes and devices are left
 *   out on Windows, which has no such files, and links, which need a special
 *   right there. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { ocflObjectPath } from '@print-to-pdf/core';
import { cutBack } from './support/cutshort.ts';
import { saveCapture, treeOf } from './support/keyshares.ts';
import { newPath, NO_LINKS, ocfl, ocflCase, removeAll, TestCase } from './support/signing.ts';

const NO_PIPES = process.platform === 'win32' ? 'no named pipes or device files on Windows' : false;
/** How long a process may take; each normally needs about a second. */
const PATIENCE_MS = 30_000;
const LIMIT = { timeout: 3 * PATIENCE_MS } as const;

after(removeAll);

/** The function under test and its error. */
interface PlainFile {
  readPlainFile(path: string, limit?: number): Promise<Uint8Array | undefined>;
  readonly NotPlainFileError: new (path: string) => Error;
}
const SOURCE = new URL('../src/plainfile.ts', import.meta.url).href;
/** Loaded by each test, so a missing module fails only the tests that need it. */
const plainFile = async (): Promise<PlainFile> => (await import(SOURCE)) as PlainFile;

const openPipe = (path: string): void => void execFileSync('mkfifo', [path]);

/**
 * What: Runs Node in a process of its own and gives its exit code and text;
 *   one that takes too long is ended and fails the test.
 * Why: A process held by a pipe cannot end its own waiting.
 * Security/quality: Ended for good, as it may not listen to a request.
 */
async function inChild(args: readonly string[]): Promise<{ readonly code: number; readonly text: string }> {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, args, { env: { ...process.env, PRINT_TO_PDF_CONFIG_DIR: newPath('settings') }, timeout: PATIENCE_MS, killSignal: 'SIGKILL' }, (error, out, err) => {
      if (error?.killed === true) reject(new Error('it waits and does not come to an end'));
      else resolve({ code: error === null ? 0 : Number(error.code), text: `${out}${err}` });
    });
  });
}

describe('reading an ordinary file', () => {
  /** A new file with these bytes (test helper). */
  const fileOf = (bytes: Uint8Array): string => {
    const path = newPath('file');
    writeFileSync(path, bytes);
    return path;
  };
  /** Bytes in which every place can be told from its neighbours (test helper). */
  const bytes = (length: number): Uint8Array => Uint8Array.from({ length }, (_, i) => (i * 7 + (i >> 8)) & 255);

  it('gives its bytes, also of an empty and of a large file', async () => {
    const { readPlainFile } = await plainFile();
    // Evidence is larger than any limit made for small files.
    for (const length of [0, 1, 70_000, 5 * 1024 * 1024]) {
      const want = bytes(length);
      const got = await readPlainFile(fileOf(want));
      assert.ok(got !== undefined && Buffer.from(got).equals(want), `${length} bytes`);
    }
  });

  it('gives nothing for a file larger than the limit, and every byte up to it', async () => {
    const { readPlainFile } = await plainFile();
    for (const limit of [1, 100, 65_536]) {
      for (const length of [0, limit - 1, limit]) {
        const want = bytes(length);
        const got = await readPlainFile(fileOf(want), limit);
        assert.ok(got !== undefined && Buffer.from(got).equals(want), `${length} bytes, limit ${limit}`);
      }
      for (const length of [limit + 1, limit * 3]) assert.equal(await readPlainFile(fileOf(bytes(length)), limit), undefined, `${length} bytes, limit ${limit}`);
    }
  });

  it('passes on the error of the system if there is no such file', async () => {
    const { readPlainFile, NotPlainFileError } = await plainFile();
    for (const limit of [undefined, 10]) {
      await assert.rejects(readPlainFile(newPath('nothing'), limit), (error: NodeJS.ErrnoException) => error.code === 'ENOENT' && !(error instanceof NotPlainFileError));
    }
  });

  it('refuses a folder', async () => {
    const { readPlainFile, NotPlainFileError } = await plainFile();
    const folder = newPath('folder');
    mkdirSync(folder);
    for (const limit of [undefined, 10]) await assert.rejects(readPlainFile(folder, limit), NotPlainFileError);
  });

  it('refuses a link, whatever it leads to', { skip: NO_LINKS }, async () => {
    const { readPlainFile, NotPlainFileError } = await plainFile();
    const folder = newPath('folder');
    mkdirSync(folder);
    for (const target of [fileOf(bytes(5)), folder, newPath('nothing')]) {
      const link = newPath('link');
      symlinkSync(target, link);
      for (const limit of [undefined, 10]) await assert.rejects(readPlainFile(link, limit), NotPlainFileError);
    }
  });

  it('refuses a pipe and a device at once', { skip: NO_PIPES, ...LIMIT }, async () => {
    const pipe = newPath('pipe');
    openPipe(pipe);
    const script = `const { readPlainFile, NotPlainFileError } = await import(${JSON.stringify(SOURCE)});
      for (const path of ${JSON.stringify([pipe, '/dev/null', '/dev/zero'])}) for (const limit of [undefined, 10])
        console.log(await readPlainFile(path, limit).then(() => 'read', (e) => e instanceof NotPlainFileError ? 'refused' : String(e)));`;
    const { code, text } = await inChild(['--input-type=module', '--eval', script]);
    assert.deepEqual([code, text.trim().split('\n')], [0, Array.from({ length: 6 }, () => 'refused')]);
  });
});

describe('a named pipe in the place of a file of the storage', { skip: NO_PIPES }, () => {
  let whole: TestCase;
  /** A case with its first event only. */
  let opened: TestCase;
  let capture = '';
  const objects = new Map<'log' | 'capture' | 'log of one event', string>();
  before(async () => {
    whole = await TestCase.make('ocfl');
    opened = await whole.copy();
    capture = await saveCapture(newPath('captures'));
    await ocflCase.importCapture(whole.dir, capture, { copied: true });
    await whole.note();
    const { store, members } = await ocflCase.readOcflCase(whole.dir);
    objects.set('log', await ocflObjectPath(`urn:uuid:${store.info.logObject}`));
    objects.set('log of one event', objects.get('log') as string);
    objects.set('capture', await ocflObjectPath(`urn:uuid:${members[0]?.captureId as string}`));
  }, LIMIT);

  const CHECK = (dir: string): string[] => ['case', 'check', dir];
  const NOTE = (dir: string): string[] => ['case', 'note', dir, '--note', 'afterwards'];
  /** Each place: the object, the path in it, the command and the exit codes it may end with; "begun" if saving the last version was cut short. */
  const PLACES: Readonly<Record<string, readonly [object: 'log' | 'capture' | 'log of one event', file: () => string, args: (dir: string) => string[], codes: readonly number[], begun?: 'begun']>> = {
    'a line of the case log, for the check': ['log', () => 'v2/content/log/2.jsonl', CHECK, [1]],
    'the inventory at the top of the case log, for the check': ['log', () => 'inventory.json', CHECK, [1]],
    'the hash file at the top of the case log, for the check': ['log', () => 'inventory.json.sha256', CHECK, [1]],
    'the inventory at the top of a capture, for the check': ['capture', () => 'inventory.json', CHECK, [1]],
    'a file of a capture, for the check': ['capture', () => `v1/content/${basename(capture)}/manifest.json`, CHECK, [1]],
    // The newest version is whole, so whether a line is still added is open.
    'the inventory of the version before the last, for a note': ['log', () => 'v2/inventory.json', NOTE, [0, 2]],
    'the hash file of the version before the last, for a note': ['log', () => 'v2/inventory.json.sha256', NOTE, [0, 2]],
    // Before such a version is finished, all it holds is read.
    'the line of a step cut short, for the check': ['log', () => 'v3/content/log/3.jsonl', CHECK, [1], 'begun'],
    'the line of a step cut short, for a note': ['log', () => 'v3/content/log/3.jsonl', NOTE, [2], 'begun'],
    'the line of a first step cut short, for the check': ['log of one event', () => 'v1/content/log/1.jsonl', CHECK, [1], 'begun'],
    'the line of a first step cut short, for a note': ['log of one event', () => 'v1/content/log/1.jsonl', NOTE, [2], 'begun'],
  };
  for (const [what, [object, file, args, codes, begun]] of Object.entries(PLACES)) {
    it(`does not hold the command: ${what}`, LIMIT, async () => {
      const c = await (object === 'log of one event' ? opened : whole).copy();
      const folder = join(c.dir, ocfl.OCFL_FOLDER, ...(objects.get(object) as string).split('/'));
      if (begun !== undefined) await cutBack(folder, 'inventory and hash old');
      const path = join(folder, ...file().split('/'));
      rmSync(path);
      openPipe(path);
      const before = await treeOf(join(c.dir, ocfl.OCFL_FOLDER));
      const child = fileURLToPath(new URL('./support/journalchild.ts', import.meta.url));
      const { code, text } = await inChild([child, JSON.stringify([...args(c.dir), '--lang', 'en', '--no-trusted-list', '--no-timestamp', '--no-device'])]);
      assert.ok(codes.includes(code), `code ${code}: ${text}`);
      assert.doesNotMatch(text, /^\s*OK\b/mu);
      if (code !== 0) assert.deepEqual(await treeOf(join(c.dir, ocfl.OCFL_FOLDER)), before, 'nothing is written');
    });
  }
});
