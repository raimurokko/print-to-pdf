/**
 * What: Tests what "case open" says and leaves behind when it fails or is
 *   stopped after it has started to record the opening: while recording,
 *   after the record while decrypting, and while moving the copy into the
 *   target. Also the words for entries a failed move leaves in place, and
 *   the set-aside files in the JSON output of "case add".
 * Why: The log entry of an opening must never be taken for a copy, the user
 *   must learn where a system error happened, and no decrypted text may
 *   stay in the temporary folder after a stop signal.
 * Security/quality: Each test makes its own folders below a private
 *   temporary root; no network (time-stamps are off). Stop points and
 *   failing steps reach the tool only through run()'s hooks, never through
 *   the command line or the environment.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { lstatSync, openSync, readdirSync, rmdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { chmod, link, lstat, mkdir, mkdtemp, readdir, readFile, rename, rm, rmdir, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, custodyFileName, custodyStampFolder, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { withCaseLock } from '../src/casejournal.ts';
import { cliMessages } from '../src/messages.ts';
import { initOcflCase, type MoveFs } from '../src/ocflcase.ts';
import { moveFailedError, run, type RunHooks } from '../src/run.ts';
import { saveBundle } from '../src/writer.ts';
import { cleanUpAndEnd, refusing } from './support/busyfs.ts';

let root = '';
let env: NodeJS.ProcessEnv = {};
const PP = 'burst swarm slender curve ability various';
const SP = 'signatur-passwort-456';
const OPEN_CHILD = join(import.meta.dirname, 'support', 'open-child.ts');
/** Longest wait for a child process, so a missing exit fails instead of hanging. */
const CHILD_LIMIT_MS = 60_000;
/**
 * Longest time for the test with a lock that stays: it makes, encrypts and
 * opens whole cases, which takes seconds and on a busy computer over a
 * minute; the limit is only there for a try that never ends.
 */
const LEFT_LOCK_LIMIT_MS = 180_000;
const NO_SIGNALS = process.platform === 'win32' ? 'no catchable stop signals on Windows' : false;
/** chmod does not lock a folder on Windows, and root may write anyway. */
const NO_LOCKING = process.platform === 'win32' ? 'chmod does not lock folders on Windows' : process.getuid?.() === 0 ? 'root may write into read-only folders' : false;
let n = 0;

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-openfail-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), PP, SP };
});
cleanUpAndEnd(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** A fresh folder name under the test root (test helper). */
function fresh(name: string): string {
  n += 1;
  return join(root, `${name}-${n}`);
}

/** Runs the command line; exit code, standard output and error text (test helper). */
async function cli(args: string[], hooks: RunHooks = {}, lang = 'en'): Promise<{ code: number; out: string; text: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await run([...args, '--lang', lang, '--no-timestamp', '--no-device'], env, { out: (t) => out.push(t), err: (t) => err.push(t) }, hooks);
  return { code, out: out.join('\n'), text: err.join('\n') };
}

/** An encrypted case made from a new plain case (test helper). */
async function lockedCase(): Promise<string> {
  const plain = fresh('plain');
  assert.equal((await cli(['case', 'init', plain, '--signing-passphrase', 'env:SP'])).code, 0);
  const locked = fresh('locked');
  assert.equal((await cli(['case', 'encrypt', plain, locked, '--passphrase', 'env:PP'])).code, 0);
  return locked;
}

/** Number of events in an encrypted case's seal (test helper). */
async function events(locked: string): Promise<number> {
  return (await readFile(join(locked, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '' && (JSON.parse(l) as { action?: string }).action === 'event').length;
}

/** Whether a path exists (test helper). */
async function exists(path: string): Promise<boolean> {
  return lstat(path).then(() => true, () => false);
}

/** Runs a test body with the process's temporary folder set to a fresh one (test helper). */
async function withTemp<T>(body: (temp: string) => Promise<T>): Promise<T> {
  const temp = fresh('tmp');
  await mkdir(temp);
  const old = process.env.TMPDIR;
  process.env.TMPDIR = temp;
  try {
    return await body(temp);
  } finally {
    if (old === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = old;
  }
}

/** The real file system steps, with every placement into the target failing with ENOSPC (test helper). */
function placementFails(): MoveFs {
  // As Node reports a failed link or rename: the source as path, the
  // new name as dest.
  const full = (path: string, dest: string): never => {
    const e: NodeJS.ErrnoException & { dest?: string } = new Error(`ENOSPC: injected, ${path} -> ${dest}`);
    e.code = 'ENOSPC';
    e.path = path;
    e.dest = dest;
    throw e;
  };
  return {
    mkdir: async (p, o) => void (await mkdir(p, o)),
    writeFile: async (p, d, o) => writeFile(p, d, o),
    rename: async (a, b) => full(a, b),
    link: async (a, b) => full(a, b),
    rm: async (p, o) => rm(p, o),
    rmdir: async (p) => rmdir(p),
    unlink: async (p) => unlink(p),
    lstat: async (p) => lstat(p, { bigint: true }),
    readdir: async (p) => readdir(p),
    rmSync: (p, o) => rmSync(p, o),
    rmdirSync: (p) => rmdirSync(p),
    unlinkSync: (p) => unlinkSync(p),
    lstatSync: (p) => lstatSync(p, { bigint: true }),
    readdirSync: (p) => readdirSync(p),
    writeFileSync: (p, d, o) => writeFileSync(p, d, o),
    createSync: (p, mode) => openSync(p, 'wx+', mode),
    fillSync: (_p, handle, d) => writeFileSync(handle, d),
  };
}

describe('an opening that fails after it was recorded', () => {
  it('says the opening is in the log, that no copy was made, and where the disk refused (decrypting)', { skip: NO_LOCKING }, async () => {
    const locked = await lockedCase();
    const before = await events(locked);
    const target = fresh('copy');
    await withTemp(async (temp) => {
      // The private folder for the decrypted copy is made read-only right
      // after it is made, as a full or locked disk would refuse it.
      let openTmp = '';
      const r = await cli(['case', 'open', locked, target, '--passphrase', 'env:PP'], {
        pause: async (p) => {
          if (p !== 'open-claimed') return;
          const made = (await readdir(temp)).filter((x) => x.startsWith('ptp-case-'));
          assert.equal(made.length, 1, made.join(','));
          openTmp = join(temp, made[0] as string);
          await chmod(openTmp, 0o500);
        },
      });
      assert.notEqual(r.code, 0);
      assert.equal(await events(locked), before + 1, 'the opening was recorded before decrypting');
      assert.match(r.text, /The opening is now in the log of the encrypted case \(event \d+: opened-read, signed\)/u, r.text);
      assert.ok(r.text.includes(`But the open copy could not be made (reason below): ${target}`), r.text);
      assert.match(r.text, /The move or opening failed \(for example no permission to write, or the disk is full\)/u, 'named as a system error, not as the case\'s');
      assert.ok(r.text.includes(openTmp), `the reason names the folder that refused: ${r.text}`);
      assert.match(r.text, /\((EACCES|EPERM)\)/u);
      assert.ok(r.text.indexOf('now in the log') < r.text.indexOf('The move or opening failed'), 'the notice comes before the reason');
      assert.equal(await exists(target), false, 'the target made for the copy is gone, marker included');
      assert.deepEqual(await readdir(temp), [], 'the temporary folder is removed');
    });
  });

  it('says the same when the move into the target fails after the record', async () => {
    const locked = await lockedCase();
    const before = await events(locked);
    const target = fresh('copy');
    await withTemp(async (temp) => {
      const r = await cli(['case', 'open', locked, target, '--passphrase', 'env:PP'], { moveFs: placementFails() });
      assert.notEqual(r.code, 0);
      assert.equal(await events(locked), before + 1);
      assert.match(r.text, /The opening is now in the log of the encrypted case/u, r.text);
      assert.ok(r.text.includes(`But the open copy could not be made (reason below): ${target}`), r.text);
      // The place in the target that could not be written is named (any
      // system's spelling of the path), not the working folder.
      assert.match(r.text, /The move or opening failed/u, r.text);
      assert.ok(r.text.includes(`${resolve(target)}${sep}`) && r.text.includes('(ENOSPC)'), `move-failed names the target: ${r.text}`);
      assert.doesNotMatch(r.text, /\.ptp-move-/u, 'not the working folder');
      assert.equal(await exists(join(target, '.incomplete')), false, 'no marker left');
      assert.deepEqual(await readdir(temp), []);
    });
  });
});

/** Waits until a child says "at …", sends a signal and waits for its end, within a time limit (test helper). */
async function stopAndWait(child: ReturnType<typeof spawn>, at: string, signal: NodeJS.Signals): Promise<{ code: number | null; out: string; err: string }> {
  let out = '';
  let err = '';
  child.stderr?.on('data', (d: Buffer) => {
    err += d.toString();
  });
  const ended = new Promise<number | null>((resolve) => child.on('exit', (code) => resolve(code)));
  let timer: NodeJS.Timeout | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`the child did not end within ${CHILD_LIMIT_MS} ms (at ${at}): ${err}`));
    }, CHILD_LIMIT_MS);
  });
  try {
    await Promise.race([
      limit,
      new Promise<void>((resolve, reject) => {
        child.stdout?.on('data', (d: Buffer) => {
          out += d.toString();
          if (out.includes('at ')) resolve();
          if (out.includes('done')) reject(new Error(`the child finished without stopping at ${at}: ${out} ${err}`));
        });
        child.on('exit', () => reject(new Error(`the child ended early: ${err}`)));
      }),
    ]);
    child.kill(signal);
    const code = await Promise.race([limit, ended]);
    return { code, out, err };
  } finally {
    clearTimeout(timer);
  }
}

describe('an opening that is stopped', () => {
  it('says what may be in the log, leaves no decrypted folder behind, and names no reason that does not follow', { skip: NO_SIGNALS }, async () => {
    const locked = await lockedCase();
    for (const point of ['open-claimed', 'open-recording', 'open-recorded'] as const) {
      const temp = fresh(`tmp-${point}`);
      await mkdir(temp);
      const target = fresh(`stopped-${point}`);
      const child = spawn(process.execPath, [OPEN_CHILD, point, 'case', 'open', locked, target, '--passphrase', 'env:PP', '--lang', 'en', '--no-timestamp', '--no-device'], { env: { ...process.env, ...env, TMPDIR: temp }, stdio: ['ignore', 'pipe', 'pipe'] });
      const r = await stopAndWait(child, point, 'SIGINT');
      assert.equal(r.code, 130, `${point}: ${r.err}`);
      assert.deepEqual((await readdir(temp)).filter((x) => x.startsWith('ptp-case-')), [], `${point}: no private folder (plain text) is left`);
      assert.equal(await exists(target), false, `${point}: the target is given back`);
      assert.doesNotMatch(r.err, /reason below/u, `${point}: no reason follows a stop, so none is announced`);
      if (point === 'open-claimed') assert.doesNotMatch(r.err, /in the log/u, 'nothing was recorded yet');
      if (point === 'open-recording') {
        // Stopped while the opening is being recorded: whether the line was
        // written is not known, so the user is pointed to the check.
        assert.ok(r.err.includes(`Stopped. The opening may already be in the log of the encrypted case; no open copy was made. Check with: case check ${locked}`), r.err);
      }
      if (point === 'open-recorded') {
        assert.match(r.err, /The opening is now in the log of the encrypted case \(event \d+: opened-read, signed\)/u, r.err);
        assert.ok(r.err.includes(`Stopped. The open copy was not made: ${target}`), r.err);
      }
    }
  });

  it('says it in German, too', { skip: NO_SIGNALS }, async () => {
    const locked = await lockedCase();
    const temp = fresh('tmp-de');
    await mkdir(temp);
    const target = fresh('stopped-de');
    const child = spawn(process.execPath, [OPEN_CHILD, 'open-recorded', 'case', 'open', locked, target, '--passphrase', 'env:PP', '--lang', 'de', '--no-timestamp', '--no-device'], { env: { ...process.env, ...env, TMPDIR: temp }, stdio: ['ignore', 'pipe', 'pipe'] });
    const r = await stopAndWait(child, 'open-recorded', 'SIGINT');
    assert.equal(r.code, 130, r.err);
    assert.match(r.err, /Das Öffnen steht jetzt im Protokoll/u, r.err);
    assert.ok(r.err.includes(`Abgebrochen. Die offene Kopie wurde nicht angelegt: ${target}`), r.err);
    assert.doesNotMatch(r.err, /Grund folgt/u);
  });
});

describe('an encryption that is stopped', () => {
  it('leaves no plain copy and no encrypted case behind', { skip: NO_SIGNALS }, async () => {
    const d = fresh('to-encrypt');
    await initOcflCase(d, { env });
    for (const point of ['encrypt-copied', 'encrypt-checked', 'encrypt-written', 'encrypt-locking'] as const) {
      const temp = fresh(`tmp-${point}`);
      await mkdir(temp);
      const target = fresh(`stopped-${point}`);
      const child = spawn(process.execPath, [OPEN_CHILD, point, 'case', 'encrypt', d, target, '--passphrase', 'env:PP', '--lang', 'en', '--no-timestamp', '--no-device'], { env: { ...process.env, ...env, TMPDIR: temp }, stdio: ['ignore', 'pipe', 'pipe'] });
      const r = await stopAndWait(child, point, 'SIGINT');
      assert.equal(r.code, 130, `${point}: ${r.err}`);
      assert.deepEqual((await readdir(temp)).filter((x) => x.startsWith('ptp-case-')), [], `${point}: no private folder (plain text) is left`);
      assert.equal(await exists(target), false, `${point}: nothing was encrypted`);
    }
  });
});

describe('a lock file the command could not delete', () => {
  it('is named at the end, in the language of the command, also with a proxy, and the result stands', { timeout: LEFT_LOCK_LIMIT_MS }, async () => {
    const locked = await lockedCase();
    for (const lang of ['de', 'en'] as const) {
      const elsewhere = fresh(`left-lock-${lang}`);
      await mkdir(elsewhere);
      // A step inside the command whose lock cannot be removed.
      const pause = async (point: string): Promise<void> => {
        if (point === 'open-claimed') await withCaseLock(elsewhere, async () => undefined, refusing('EPERM', { 'remove lock': Infinity }).fs);
      };
      const r = await cli(['case', 'open', locked, fresh(`left-lock-copy-${lang}`), '--passphrase', 'env:PP', ...(lang === 'en' ? ['--proxy', 'socks5://127.0.0.1:9'] : [])], { pause }, lang);
      // Every real lock in the command was free; only this one is named.
      assert.equal(r.code, 0, r.text);
      assert.deepEqual(r.text.split('\n').filter((l) => l.includes('.lock')), [cliMessages(lang).lockLeft(join(elsewhere, '.lock'))]);
    }
  });
});

describe('words for entries a failed move or opening leaves in place', () => {
  it('say why they stay, that they may be decrypted contents of the case, and that the marker stays', () => {
    const en = cliMessages('en').caseProblem('foreign-left', 'copy/mine.txt');
    assert.match(en, /made by someone else, changed since, or not readable\), so they stay where they are: copy\/mine\.txt\. .* decrypted\. The marker \.incomplete stays/u);
    assert.doesNotMatch(en, /What the tool had put into the target was taken back: /u, 'not a claim that everything was taken back');
    const de = cliMessages('de').caseProblem('foreign-left', 'copy/mine.txt');
    assert.match(de, /von jemand anderem angelegt, seitdem geändert oder nicht lesbar\); sie bleiben deshalb liegen: copy\/mine\.txt\. .* entschlüsselte\. Die Markierung \.incomplete bleibt/u);
  });
});

/** Saves one loose capture with the real writer (test helper). */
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

describe('the JSON output of case add', () => {
  it('lists the side-folder files that were not taken into the case', async () => {
    const d = fresh('json-add');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const loose = await capture(fresh('loose'));
    const lines = (await readFile(join(dirname(loose), custodyFileName(basename(loose))), 'utf8')).split('\n').filter((l) => l !== '').length;
    const side = join(dirname(loose), custodyStampFolder(basename(loose)));
    await mkdir(side, { recursive: true });
    await writeFile(join(side, `${lines + 1}.dsig`), '{}');
    const r = await cli(['case', 'add', d, loose, '--json']);
    assert.equal(r.code, 0, r.text);
    const json = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { event?: string; setAside?: unknown });
    const added = json.find((e) => e.event === 'case');
    assert.ok(added !== undefined, r.out);
    assert.deepEqual(added.setAside, [`${custodyStampFolder(basename(loose))}/${lines + 1}.dsig`]);
  });
});

describe('a system error without a file name', () => {
  it('names the folder being written instead', () => {
    const e: NodeJS.ErrnoException = new Error('ENOSPC: no space left');
    e.code = 'ENOSPC';
    const named = moveFailedError(e, '/some/folder') as Error & { reason?: string };
    assert.equal(named.reason, 'move-failed');
    assert.equal(named.message, '/some/folder (ENOSPC)');
  });
});
