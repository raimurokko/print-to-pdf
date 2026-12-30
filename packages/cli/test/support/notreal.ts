/**
 * What: Helpers for the tests of a case in which a link or a named pipe lies
 *   in the place of a file or folder: a sample case that holds every kind of
 *   entry, the list of its entries, the exchange of one entry, the words the
 *   user has to read, and commands run in a second process that is ended if
 *   it does not come to an end.
 * Why: The check, the commands that write and the case report are tested on
 *   the same states.
 * Security/quality: Only the private folder of the test file is changed, and
 *   each exchanged entry is put back. A named pipe is only met by a process
 *   of its own (see notreal-child.ts), as opening one can hold a process for
 *   good. No network.
 */
import { OWN_HOME } from './ownhome.ts';
import assert from 'node:assert/strict';
import { type ChildProcess, execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, renameSync, rmdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, join, relative, sep } from 'node:path';
import { createInterface } from 'node:readline';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import type { DeviceKey } from '../../src/device.ts';
import { type How, type Lang, type Said, said, times } from './checksaid.ts';
import { treeOf } from './keyshares.ts';
import { cases, type Layout, newPath, ocfl, ocflCase, TestCase } from './signing.ts';

/** Named pipes do not exist as files on Windows. */
export const NO_PIPES = process.platform === 'win32' ? 'no named pipes on Windows' : false;

/** The words up to the paths, and the words behind them. */
export const NOT_REAL: Readonly<Record<Lang, readonly [before: string, after: string]>> = {
  de: ['Hier muss eine echte Datei oder ein echter Ordner der Akte liegen. Dort liegt aber etwas anderes, zum Beispiel ein Link oder ein Ordner statt einer Datei: ', '. Der Inhalt gehört damit nicht sicher zur Akte. Löschen Sie nichts. Vergleichen Sie die Akte mit einer anderen Kopie, oder holen Sie sie aus einer Sicherung.'],
  en: ['There must be a real file or folder of the case here. But there is something else, for example a link, or a folder in place of a file: ', '. So the content is not safely part of the case. Delete nothing. Compare the case with another copy, or restore it from a backup.'],
};
/** Said if nothing else of the case was looked at. */
export const REST: Readonly<Record<Lang, string>> = { de: 'Der Rest der Akte wurde nicht geprüft.', en: 'The rest of the case was not checked.' };

/**
 * What: Shows that a text says once, word for word, that these entries are
 *   not real ones, and names no other.
 * Why: The way out (compare, delete nothing) is part of the message.
 * Security/quality: Several paths may come in any order.
 */
export function saysNotReal(text: string, lang: Lang, paths: readonly string[]): void {
  const [before, after] = NOT_REAL[lang];
  assert.equal(times(text, before), 1, `the message is there once: ${text}`);
  assert.equal(times(text, after), 1, `with what to do: ${text}`);
  const named = text.slice(text.indexOf(before) + before.length, text.indexOf(after));
  assert.deepEqual(named.split(', ').sort(), [...paths].sort(), 'the paths');
}

/** A case with two captures, and the names of their folders. */
export interface Sample {
  readonly c: TestCase;
  readonly folders: readonly [string, string];
}

/**
 * What: Saves an invented capture with a private record next to it.
 * Why: The private record is a file of the case as well.
 * Security/quality: The record is invented; nothing of this computer is in it.
 */
export async function captureWithRecord(out: string, n: number, title = `Page ${n}`): Promise<string> {
  mkdirSync(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 16, 9, 0, n));
  const url = `https://example.com/${n}`;
  const pdf = new TextEncoder().encode(`%PDF-1.7 sample ${n}`);
  const capture: Capture = {
    pdf, sha256: '', suggestedName: `p${n}.pdf`, baseName: `Page${n}`, url, finalUrl: url, title, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: pdf, notes: [],
    docInfo: buildPdfDocumentInfo({ url, title, retrievedAt: date, offsetMinutes: 60 }),
  };
  const { saveBundle } = await import('../../src/writer.ts');
  return (await saveBundle(out, capture, {
    pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR',
    makeRecord: (id, files) => evidenceForCapture(capture, { id, files, source: 'cli' }),
    makePrivateRecord: (id) => new TextEncoder().encode(`{"id":"${id}","name":"invented"}\n`),
    custody: { now: () => date },
  })).folder;
}

/** The device whose signatures are in the older sample; made once, as its passphrase takes time. */
let device: Promise<DeviceKey> | undefined;

/**
 * What: Does something while a device key signs every line, as after
 *   unlocking it.
 * Why: Signatures of a device and its record are entries of a case, too.
 * Security/quality: An invented key in a settings folder of its own. It is
 *   taken out again whatever happens, or later lines would be signed unseen.
 */
async function withDevice(work: () => Promise<void>): Promise<void> {
  const { createDevice, setActiveDevice, unlockDevice } = await import('../../src/device.ts');
  device ??= (async () => {
    const env = { PRINT_TO_PDF_CONFIG_DIR: newPath('sample-device') };
    await createDevice('geraete-passwort-123', env);
    return unlockDevice('geraete-passwort-123', env);
  })();
  setActiveDevice(await device);
  try {
    await work();
  } finally {
    setActiveDevice(undefined);
  }
}

/** Stands for the answer of a further authority; it proves nothing, which is a remark only and no finding. */
const FURTHER_STAMP = Uint8Array.of(0x30, 0x00);

/**
 * What: Makes a case with two captures and their private records, chains of
 *   custody with a second line, further time-stamps of the log and of a
 *   chain, search terms and, if signed, two statements. In the older layout
 *   a device has signed a line of the log and one of a chain as well.
 * Why: Its entries are all the kinds the tool writes without the network.
 * Security/quality: Made with the functions of the tool, so the whole case
 *   passes its check; the test files show that.
 */
export async function sampleCase(layout: Layout, signed: boolean): Promise<Sample> {
  const { addCustodyEvent, stampMissing } = await import('../../src/custody.ts');
  const c = await TestCase.make(layout, { signed });
  const out = newPath('captures');
  const folders: string[] = [];
  for (const n of [1, 2]) {
    const capture = await captureWithRecord(out, n);
    folders.push(basename(capture));
    if (layout === 'ocfl') await ocflCase.importCapture(c.dir, capture, { copied: true, withPrivateRecord: true });
    else await cases.addToCase(c.dir, capture, { withPrivateRecord: true });
  }
  const first = join(c.dir, folders[0] as string);
  const handOver = async (): Promise<void> => {
    await addCustodyEvent(first, { action: 'handed-over', target: 'Archive' }, new Date(), undefined, layout === 'ocfl' ? ocflCase.ocflRecordChainHead : cases.recordChainHead);
  };
  if (layout === 'ocfl') await handOver();
  else await withDevice(handOver);
  await stampMissing(first, async () => ({ response: FURTHER_STAMP, genTime: new Date() }));
  await c.putLogFiles(new Map([[layout === 'ocfl' ? 'stamps/1.2.tsr' : 'case-log/1.2.tsr', FURTHER_STAMP]]));
  const made = await c.cli('case', 'selectors', c.dir, 'add', 'harbour');
  assert.equal(made.code, 0, made.text);
  if (signed) await c.sign();
  return { c, folders: folders as [string, string] };
}

/**
 * What: Every entry of a case, files and folders, as paths with "/". Left
 *   out are the folder of the key file, which is a remark only, and the
 *   working folder, which holds nothing of the case.
 * Why: Listed from the disk, so a kind of entry added later is tested
 *   without anyone thinking of it.
 * Security/quality: Links are listed, never followed.
 */
export function entriesOf(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .map((e) => relative(dir, join(e.parentPath, e.name)).split(sep).join('/'))
    .filter((n) => ![ocfl.STAGING_FOLDER, 'casekey'].includes(n.split('/')[0] as string))
    .sort();
}

/**
 * What: Everything in a case with its kind and content, without the working
 *   folder itself; a file left in that folder is listed.
 * Why: "Nothing was changed" is only shown by comparing all.
 * Security/quality: Pipes are named and never opened, links never followed.
 */
export async function stateOf(dir: string): Promise<readonly string[]> {
  return ((await treeOf(dir)) as readonly string[]).filter((l) => l !== `${ocfl.STAGING_FOLDER} folder`);
}

/**
 * What: Whether the folder for temporary files takes "NAME" for "name".
 * Why: Where it does, the tool reads an entry that a list of names does not
 *   show under the name it looks for; where it does not, such an entry is
 *   someone else's.
 * Security/quality: Asked of the drive itself with a file of its own, not
 *   guessed from the system: both kinds of drive exist on every system.
 */
export const IGNORES_CASE: boolean = (() => {
  const dir = mkdtempSync(join(OWN_HOME, 'spelling-'));
  writeFileSync(join(dir, 'name'), '');
  return existsSync(join(dir, 'NAME'));
})();
/** Why a test of another spelling is left out, if it is. */
export const NO_OTHER_SPELLING = IGNORES_CASE ? false : 'this drive tells upper case from lower case';
export const NO_CASE_APART = IGNORES_CASE ? 'this drive takes upper case for lower case' : false;

/** What is put in the place of an entry. */
export type Instead = 'link' | 'pipe' | 'folder' | 'file';

/**
 * What: Moves an entry out of the case and puts a link to it, a named pipe,
 *   an empty folder or a small file in its place; gives the way back.
 * Why: Behind the link are the right bytes, so only the kind of the entry
 *   can be the finding.
 * Security/quality: The way back removes only what was put there, also if
 *   it was not a success before.
 */
export function exchange(path: string, instead: Instead): () => void {
  const elsewhere = newPath('elsewhere');
  const folder = lstatSync(path).isDirectory();
  renameSync(path, elsewhere);
  if (instead === 'link') symlinkSync(elsewhere, path, folder ? 'dir' : 'file');
  else if (instead === 'pipe') execFileSync('mkfifo', [path]);
  else if (instead === 'folder') mkdirSync(path);
  else writeFileSync(path, 'x');
  return () => {
    assert.equal(lstatSync(path).isDirectory(), instead === 'folder', 'what was put there is still there');
    if (instead === 'folder') rmdirSync(path);
    else rmSync(path);
    renameSync(elsewhere, path);
  };
}

/**
 * What: Runs a command that asks an authority for time-stamps, at the given
 *   address.
 * Why: The other helper for commands switches time-stamps off.
 * Security/quality: The address is a server of the test on this computer; no
 *   trusted lists are fetched and no device key is used.
 */
export async function saidStamping(args: readonly string[], lang: Lang, authority: string): Promise<Said> {
  const { run } = await import('../../src/run.ts');
  const out: string[] = [];
  const err: string[] = [];
  const env = { ...process.env, PRINT_TO_PDF_CONFIG_DIR: newPath('settings') };
  const code = await run([...args, '--lang', lang, '--tsa', authority, '--no-trusted-list', '--no-device'], env, { out: (t) => void out.push(t), err: (t) => void err.push(t) });
  return { code, out: out.join('\n'), err: err.join('\n'), text: [...out, ...err].join('\n') };
}

/** One piece of work for the second process: a command, one that asks for time-stamps, or what a case report would show. */
export type Job = { readonly args: readonly string[]; readonly how?: Omit<How, 'hooks'> } | { readonly stamping: readonly string[]; readonly lang: Lang; readonly authority: string } | { readonly report: string; readonly lang: Lang };
/** What the second process answers. */
export type Answer = { readonly said: Said } | { readonly report: { readonly ok: boolean; readonly problems: readonly string[] } } | { readonly failed: string };

/** Shortest time after which a command counts as held, and how many times longer than a command on a whole case it may take. */
const LEAST_MS = 10_000;
const TIMES_LONGER = 12;

/** Said of a command that did not come to an end. */
export class HangsError extends Error {
  constructor(ms: number) {
    super(`it hangs: no end after ${ms} ms`);
    this.name = 'HangsError';
  }
}

/**
 * What: A second process that runs one command after the other. One that
 *   does not come to an end is ended, and the next command gets a new one.
 * Why: A process of its own for every entry would take minutes only to
 *   start; and a process held by a pipe cannot end its own waiting.
 * Security/quality: How long a command may take is measured on this computer
 *   with a whole case, so a slow one is not taken for a held one. Only the
 *   process started here is ended; its home folder lies in the one of the
 *   test file and goes with it.
 */
export class SecondProcess {
  #child: ChildProcess | undefined;
  #answers: AsyncIterator<string> | undefined;
  /** Settled once the process is gone; asked for at the start, as one that is gone does not say so again. */
  #gone: Promise<unknown> = Promise.resolve();
  #limit = 0;
  readonly #whole: string;

  /** "whole" is the folder of a case with nothing wrong in it. */
  constructor(whole: string) {
    this.#whole = whole;
  }

  /** Starts the process, if there is none (test helper). */
  #start(): void {
    if (this.#child !== undefined) return;
    const temp = mkdtempSync(join(OWN_HOME, 'second-'));
    this.#child = spawn(process.execPath, [join(import.meta.dirname, 'notreal-child.ts')], { stdio: ['pipe', 'pipe', 'inherit'], env: { ...process.env, TMPDIR: temp, TEMP: temp, TMP: temp } });
    this.#gone = once(this.#child, 'close');
    this.#answers = createInterface({ input: this.#child.stdout as NodeJS.ReadableStream })[Symbol.asyncIterator]();
  }

  /**
   * What: Sends one piece of work and waits for the answer, at most "ms".
   * Why: The answer and the end of the patience race each other.
   * Security/quality: The process is ended for good if it is late, as it may
   *   not listen to a request.
   */
  async #ask(job: Job, ms: number): Promise<Answer> {
    this.#start();
    const child = this.#child as ChildProcess;
    child.stdin?.write(`${JSON.stringify(job)}\n`);
    let timer: NodeJS.Timeout | undefined;
    const late = new Promise<undefined>((resolve) => void (timer = setTimeout(() => resolve(undefined), ms)));
    const answer = await Promise.race([(this.#answers as AsyncIterator<string>).next(), late]);
    clearTimeout(timer);
    if (answer === undefined) {
      this.#child = undefined;
      child.kill('SIGKILL');
      await this.#gone;
      throw new HangsError(ms);
    }
    assert.notEqual(answer.done, true, 'the second process ended by itself');
    return JSON.parse(answer.value) as Answer;
  }

  /**
   * What: Starts the process and measures how long a check of the whole case
   *   takes; the second one counts, as the first also loads the tool.
   * Why: The limit depends on the speed of this computer.
   * Security/quality: Must come before anything is exchanged in that case. If
   *   it fails, the process is ended here: the caller has nothing yet to end
   *   it with, and a test file never ends while its process lives.
   */
  async ready(): Promise<this> {
    let took = 0;
    try {
      for (let n = 0; n < 2; n += 1) {
        const start = performance.now();
        const answer = await this.#ask({ args: ['case', 'check', this.#whole] }, 5 * 60_000);
        assert.ok('said' in answer && answer.said.code === 0, `the whole case passes: ${JSON.stringify(answer)}`);
        took = performance.now() - start;
      }
    } catch (error) {
      await this.end();
      throw error;
    }
    this.#limit = Math.max(LEAST_MS, Math.ceil(took * TIMES_LONGER));
    return this;
  }

  /** What: The answer to one piece of work. Why: See the class. Security/quality: Only after ready(), as there is no limit before. */
  async ask(job: Job): Promise<Answer> {
    assert.notEqual(this.#limit, 0, 'ready() comes first');
    return this.#ask(job, this.#limit);
  }

  /** What: Runs a command there. Why: Most work is one. Security/quality: An error the command did not catch fails the test. */
  async said(args: readonly string[], how: Omit<How, 'hooks'> = {}): Promise<Said> {
    const answer = await this.ask({ args, how });
    assert.ok('said' in answer, `the command ends with an answer: ${JSON.stringify(answer)}`);
    return answer.said;
  }

  /**
   * What: Ends the process, if there is one.
   * Why: It ends by itself when no more work can come, and then removes its
   *   own folders. One that is still held is ended after a while.
   * Security/quality: Only the process started here is ended, and this always
   *   comes to an end, also if the process was gone before.
   */
  async end(): Promise<void> {
    const child = this.#child;
    this.#child = undefined;
    if (child === undefined) return;
    child.stdin?.end();
    const timer = setTimeout(() => child.kill('SIGKILL'), LEAST_MS);
    await this.#gone;
    clearTimeout(timer);
  }
}

/** Runs a command and gives what it said; in this process, or in a second one. */
export type Runner = (args: readonly string[], how?: Omit<How, 'hooks'>) => Promise<Said>;
/** The commands of this process. */
export const HERE: Runner = (args, how) => said(args, how);

/** The one JSON event of a check among all that was said (test helper). */
export function eventOf(r: Said): Readonly<Record<string, unknown>> {
  const events = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as Record<string, unknown>).filter((e) => e['event'] === 'case' && e['action'] === 'check');
  assert.equal(events.length, 1, `one event of the check: ${r.text}`);
  return events[0] as Record<string, unknown>;
}
