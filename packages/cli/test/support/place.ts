/**
 * What: What the tests of placing an encrypted case share: one set of cases
 *   made once, a folder of its own for every run, the whole state of that
 *   folder before and after, and the runs themselves (see placerun.ts).
 * Why: A run that failed must leave everything as it was. That is only shown
 *   by comparing everything: the original, the target, the key shares, the
 *   settings and the folder for temporary files, with content and rights.
 * Security/quality: Everything lies below one private folder that goes at the
 *   end. A run gets a short list of variables and nothing else, so no access
 *   data of the computer can reach it; no network (no time-stamps, no lists).
 */
import assert from 'node:assert/strict';
import { type ChildProcess, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { cp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, relative, sep } from 'node:path';
import { Worker } from 'node:worker_threads';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { appendToEncryptedCase, checkSeal, openCase } from '../../src/casecrypt.ts';
import { lockWithKey, openWithKey } from '../../src/casekeys.ts';
import { deviceFingerprint } from '../../src/device.ts';
import { saveBundle } from '../../src/writer.ts';
import { type Act, type Places, type Plan, type Report, rights } from './placerun.ts';

export const COMMANDS = ['init', 'encrypt', 'rekey'] as const;
export type Command = (typeof COMMANDS)[number];

/** Passphrases, by the variable that holds them. */
export const SECRETS = { PP: 'burst swarm slender curve ability various', NP: 'meadow copper lantern orbit velvet thirteen', DP: 'geraete-passwort-123', SHORT: 'short' } as const;
const TITLE = 'Hafen Nord Geheimrecherche';
/** Words that show a plain case or a key share in a file. */
const SECRET_WORDS = [TITLE, 'secret-source.example', 'caseKeySha256', ...Object.values(SECRETS)];
/** What every command gets: no network, no device key. */
const QUIET = ['--no-timestamp', '--no-device', '--no-trusted-list'];
/** Key shares: any two of three open the case, and nothing else does. */
export const SHARE_COUNT = 3;
const CHILD = join(import.meta.dirname, 'place-child.ts');
/** Longest wait for one run, so a run that never ends fails instead. */
const RUN_LIMIT_MS = 90_000;
/** How many runs go side by side. */
const SIDE_BY_SIDE = 2;

/** chmod does not lock a folder on Windows, and root may write anyway. */
export const NO_LOCKING = process.platform === 'win32' ? 'chmod does not lock folders on Windows' : process.getuid?.() === 0 ? 'root may write into read-only folders' : false;
export const NO_SIGNALS = process.platform === 'win32' ? 'no catchable stop signals on Windows' : false;

let root = '';
let count = 0;
/** The options that open the encrypted cases (see makeBases). */
export let opening: readonly string[] = [];
/** Keys the runs derived so far, handed to every later run. */
const derived = new Map<string, readonly [string, string]>();

/** SHA-256 as hex (test helper). */
const sha = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');

/**
 * What: The whole state of a folder: every entry with its kind, its rights
 *   and the hash of its content.
 * Why: Comparing two of them shows every change, wherever it is.
 * Security/quality: Links are named, never followed.
 */
export function stateOf(folder: string): Record<string, string> {
  const all: Record<string, string> = {};
  const walk = (path: string): void => {
    const info = lstatSync(path);
    const name = relative(folder, path).split(sep).join('/') || '.';
    const mode = (info.mode & 0o7777).toString(8);
    if (info.isSymbolicLink()) all[name] = `link ${readlinkSync(path)}`;
    else if (info.isDirectory()) {
      all[name] = `folder ${mode}`;
      for (const n of readdirSync(path).sort()) walk(join(path, n));
    } else all[name] = `file ${mode} ${sha(readFileSync(path))}`;
  };
  walk(folder);
  return all;
}

/** What differs between two states, readable in a failure message. */
function changes(before: Record<string, string>, now: Record<string, string>): string[] {
  return [...new Set([...Object.keys(before), ...Object.keys(now)])].sort().filter((n) => before[n] !== now[n]).map((n) => `${before[n] === undefined ? 'new' : now[n] === undefined ? 'gone' : 'changed'}: ${n}`);
}

/** The variables of one run; nothing else of the computer's gets in. */
function variables(home: string, temp: string, more: Readonly<Record<string, string>> = {}): Record<string, string> {
  const kept = Object.fromEntries(['PATH', 'SystemRoot', 'SYSTEMROOT'].flatMap((n) => (process.env[n] === undefined ? [] : [[n, process.env[n]]])));
  return {
    ...kept,
    ...SECRETS,
    HOME: home,
    USERPROFILE: home,
    APPDATA: join(home, 'AppData'),
    LOCALAPPDATA: join(home, 'AppData'),
    XDG_CONFIG_HOME: join(home, '.config'),
    XDG_CACHE_HOME: join(home, '.cache'),
    PRINT_TO_PDF_CONFIG_DIR: join(home, 'settings'),
    TMPDIR: temp,
    TMP: temp,
    TEMP: temp,
    ...more,
  };
}

/**
 * What: Shows that a run said nothing secret: no case key, no part of a key
 *   share it made or was given, no hash of a case key, no passphrase.
 * Why: What a command prints ends up in terminals, logs and mails. This holds
 *   for every run of these tests, whichever way it failed or was stopped.
 * Security/quality: The run keeps a copy of each case key it splits and of
 *   its shares, as a run may fail before it writes one. Beginning, middle and
 *   end of each are looked for, and what every case key begins with. The
 *   passphrase that is too short is a common word and left out.
 */
function saysNothingSecret(plan: Plan, said: string): void {
  const own = plan.sharesCopy !== undefined && existsSync(plan.sharesCopy) ? readFileSync(plan.sharesCopy, 'utf8').split('\n').filter((l) => l !== '').flatMap((l) => JSON.parse(l) as string[]) : [];
  const given = plan.args.flatMap((a, i) => {
    if (plan.args[i - 1] !== '--share') return [];
    const { share, caseKeySha256 } = JSON.parse(readFileSync(a, 'utf8')) as { share: string; caseKeySha256: string };
    return [share, caseKeySha256];
  });
  const words = new Set<string>(['caseKeySha256', 'ptp-ck1-', ...Object.values(SECRETS).filter((s) => s !== SECRETS.SHORT)]);
  for (const text of [...own, ...given]) {
    const middle = Math.floor(text.length / 2);
    for (const word of [text.slice(0, 16), text.slice(middle, middle + 16), text.slice(-16)]) {
      assert.ok(word.length >= 16, 'something to look for');
      words.add(word);
    }
  }
  // The secret itself stays out of the test's own message, too.
  assert.ok(![...words].some((w) => said.includes(w)), `something secret was said by: ${plan.args.slice(0, 2).join(' ')}`);
  if (plan.sharesCopy !== undefined) rmSync(plan.sharesCopy, { force: true });
}

/** Workers that have done a run and wait for the next one. */
const idle: Worker[] = [];

/**
 * What: Runs a plan in a worker of this process and gives its report.
 * Why: See placerun.ts. A worker is used again, as loading the tool takes as
 *   long as a run.
 * Security/quality: A worker does one run at a time and gets the next one only
 *   after it has sent a report; one that failed or took too long is ended.
 *   While it waits it does not keep the test process alive.
 */
async function inWorker(plan: Plan): Promise<Report> {
  const worker = idle.pop() ?? new Worker(CHILD, { env: {} });
  let timer: NodeJS.Timeout | undefined;
  let whole = false;
  const ends = new AbortController();
  worker.ref();
  try {
    const report = await new Promise<Report>((resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`the run did not end within ${RUN_LIMIT_MS} ms`)), RUN_LIMIT_MS);
      once(worker, 'message', ends).then(([made]) => resolve(made as Report), reject);
      once(worker, 'exit', ends).then(([code]) => reject(new Error(`the run ended with ${String(code)} and no report`)), reject);
      worker.postMessage({ ...plan, derived: [...derived] });
    });
    whole = true;
    for (const [seed, key] of report.derived) derived.set(seed, key);
    saysNothingSecret(plan, report.out + report.err);
    return report;
  } finally {
    clearTimeout(timer);
    ends.abort();
    if (whole) {
      worker.unref();
      idle.push(worker);
    } else await worker.terminate();
  }
}

/** How a run in a process of its own ended. */
export interface Stopped {
  readonly code: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly out: string;
  readonly err: string;
  /** How many of the further signals were sent while it still ran. */
  readonly more: number;
}

/** Signals that follow the first one, each with the milliseconds after the run has begun to take back (which it must tell, see "tellBack"). */
export type Further = ReadonlyArray<readonly [signal: NodeJS.Signals, after: number]>;

/** Runs a plan in a process of its own, sends a signal once it holds (at some steps it does so itself), and any further ones once the first is being dealt with, and waits for its end. */
async function inProcess(plan: Plan, signal: NodeJS.Signals, further: Further): Promise<Stopped> {
  const child: ChildProcess = spawn(process.execPath, [CHILD, JSON.stringify({ ...plan, derived: [...derived] })], { env: { ...plan.env, NODE_COMPILE_CACHE: join(root, 'loaded') }, stdio: ['ignore', 'pipe', 'pipe'] });
  assert.ok(further.length === 0 || plan.tellBack === true, 'further signals need "tellBack"');
  let [out, err, held, back, more] = ['', '', false, false, 0];
  const again = (by: NodeJS.Signals): void => {
    if (child.exitCode === null && child.signalCode === null && child.kill(by)) more += 1;
  };
  const timer = setTimeout(() => child.kill('SIGKILL'), RUN_LIMIT_MS);
  child.stderr?.on('data', (d: Buffer) => void (err += d.toString()));
  child.stdout?.on('data', (d: Buffer) => {
    out += d.toString();
    // Two signals sent to a process that gets no time come in the order of
    // their numbers; so the next one waits until the first has arrived.
    if (!back && /^back .*\n/mu.test(out)) {
      back = true;
      for (const [by, after] of further) setTimeout(() => again(by), after);
    }
    if (held || !/^at .*\n/mu.test(out)) return;
    held = true;
    // At a step the process has sent itself the signal already.
    if (plan.holdPoint !== undefined || plan.holdLater !== undefined || /^at \d+ (?:link|rename|unlink)$/mu.test(out)) child.kill(signal);
  });
  try {
    const [code, by] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (c, s) => resolve([c, s]));
    });
    assert.ok(held, `the run ended without holding: ${out}${err}`);
    saysNothingSecret(plan, out + err);
    return { code, signal: by, out, err, more };
  } finally {
    clearTimeout(timer);
  }
}

/** Runs a job for every item, a few side by side, and reports every failure by its name. */
export async function each<T>(items: readonly T[], label: (item: T) => string, job: (item: T) => Promise<void>): Promise<void> {
  const waiting = [...items];
  const failed: string[] = [];
  const work = async (): Promise<void> => {
    for (let item = waiting.shift(); item !== undefined; item = waiting.shift()) {
      try {
        await job(item);
      } catch (error) {
        failed.push(`${label(item)}: ${(error as Error).message.split('\n').slice(0, 12).join('\n  ')}`);
      }
    }
  };
  await Promise.all(Array.from({ length: SIDE_BY_SIDE }, work));
  if (failed.length > 0) assert.fail(`${failed.length} of ${items.length} failed:\n${failed.join('\n')}`);
}

/** Saves one capture with the real writer (test helper). */
async function capture(out: string, n: number): Promise<string> {
  mkdirSync(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 16, 9, 0, n));
  const url = `https://secret-source.example/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: 'p.pdf', baseName: `Seite${n}`, url, finalUrl: url,
    title: `Seite ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: `Seite ${n}`, retrievedAt: date, offsetMinutes: 60 }),
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** The cases every run starts from, made once per test file. */
export interface Bases {
  readonly plain: string;
  readonly locked: string;
  /** The encrypted case before its device was registered. */
  readonly early: string;
  /** The encrypted case with a hand-over nobody has received yet. */
  readonly handedOver: string;
  /** Copies of the encrypted case with something new in them, by what is new. */
  readonly newer: Readonly<Record<'capture' | 'revoked device' | 'role', string>>;
  /** The encrypted case as made before cases had a signing key. */
  readonly old: string;
  /** The capture that was added to one of them, as a folder of its own. */
  readonly capture: string;
  readonly deviceId: string;
  readonly deviceFile: string;
}

/** Runs a command that has to work while the cases are made. */
async function setUp(args: readonly string[]): Promise<void> {
  const temp = join(root, 'tmp');
  const r = await inWorker({ args: [...args, '--lang', 'en'], env: variables(join(root, 'home'), temp), places: { target: join(root, 'none'), shares: join(root, 'none') }, secrets: [] });
  assert.equal(r.code, 0, `${args.join(' ')}: ${r.err.slice(0, 600)}`);
}

/** Copies a case; its name in the copy is free. */
async function copied(from: string, to: string): Promise<string> {
  await cp(from, to, { recursive: true, errorOnExist: true, force: false });
  return to;
}

/**
 * What: Turns an encrypted case into one as made before encrypted cases had
 *   a signing key.
 * Why: Such a case cannot take a signed line, and the user is told so.
 * Security/quality: Rebuilds the seal with right hashes, so the case still
 *   passes its check; test cases only.
 */
async function withoutSigning(dir: string): Promise<void> {
  const file = (name: string): string => join(dir, ...name.split('/'));
  const caseKey = new TextDecoder().decode(await openWithKey(new Uint8Array(readFileSync(file('casekey/passphrase.age'))), SECRETS.PP));
  const own = JSON.parse(new TextDecoder().decode(await openWithKey(new Uint8Array(readFileSync(file('casekey/case-recipient.age'))), caseKey))) as { secret: string };
  const bare = await lockWithKey(new TextEncoder().encode(own.secret), caseKey, true);
  writeFileSync(file('casekey/case-recipient.age'), bare);
  const info = JSON.parse(readFileSync(file('case.json'), 'utf8')) as { encrypted: Record<string, unknown> };
  delete info.encrypted['signing'];
  writeFileSync(file('case.json'), `${JSON.stringify(info, null, 2)}\n`);
  for (const name of ['signatures', 'casekey/signing.age', 'keys/casekey__signing.age.json']) rmSync(file(name), { recursive: true });
  const out: string[] = [];
  for (const line of readFileSync(file('seal.jsonl'), 'utf8').split('\n').filter((l) => l !== '')) {
    const { sha256: _old, ...body } = JSON.parse(line) as Record<string, unknown> & { files?: Record<string, string> };
    if (body.files !== undefined) body.files = Object.fromEntries(Object.entries(body.files).filter(([n]) => !n.includes('signing')).map(([n, h]) => [n, n === 'casekey/case-recipient.age' ? sha(bare) : h]));
    body['prev'] = out.length === 0 ? null : sha(out[out.length - 1] as string);
    out.push(JSON.stringify({ ...body, sha256: sha(JSON.stringify(body)) }));
  }
  writeFileSync(file('seal.jsonl'), `${out.join('\n')}\n`);
}

/**
 * What: Makes the cases every run starts from: a plain one with a capture, an
 *   encrypted one with a registered device, and copies of that with a new
 *   capture, a revoked device, a new role, and without a signing key.
 * Why: Signing takes seconds, so each is made once and copied.
 * Security/quality: Made with the commands a user would type.
 */
export async function makeBases(): Promise<Bases> {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'ptp-place-')));
  mkdirSync(join(root, 'tmp'));
  mkdirSync(join(root, 'home'));
  const [plain, first, locked, deviceFile] = ['plain', 'first', 'locked', 'device.json'].map((n) => join(root, n)) as [string, string, string, string];
  await setUp(['case', 'init', plain, '--title', TITLE, ...QUIET]);
  await setUp(['case', 'add', plain, await capture(join(root, 'loose'), 1), ...QUIET]);
  await setUp(['case', 'encrypt', plain, first, '--passphrase', 'env:PP', '--shares', '2', '--plain-shares', '2', '--shares-out', join(root, 'keys'), ...QUIET]);
  await setUp(['device', 'init', '--device-passphrase', 'env:DP']);
  await setUp(['device', 'export', deviceFile]);
  const record = JSON.parse(readFileSync(deviceFile, 'utf8')) as Parameters<typeof deviceFingerprint>[0];
  // Opened with key shares: turning a passphrase into a key takes a second
  // each time, on purpose, and no run here is about that.
  opening = readdirSync(join(root, 'keys')).sort().flatMap((n) => ['--share', join(root, 'keys', n)]);
  const open = [...opening, ...QUIET];
  await copied(first, locked);
  await setUp(['case', 'device', locked, 'add', deviceFile, '--confirm', deviceFingerprint(record), ...open]);
  const newer = { capture: join(root, 'newer-capture'), 'revoked device': join(root, 'newer-revoked'), role: join(root, 'newer-role') };
  for (const to of Object.values(newer)) await copied(locked, to);
  const second = await capture(join(root, 'loose'), 2);
  await appendToEncryptedCase(newer.capture, second, {});
  // A device knows these copies as one case; each gets settings of its own.
  await setUp(['case', 'device', newer['revoked device'], 'revoke', record.deviceId, '--reason', 'lost', ...open]);
  rmSync(join(root, 'home', 'settings'), { recursive: true });
  await setUp(['case', 'role', newer.role, '--actor', 'Kim', '--role', 'examiner', '--note', 'took over', ...open]);
  const handedOver = await copied(first, join(root, 'handed-over'));
  rmSync(join(root, 'home', 'settings'), { recursive: true });
  await setUp(['case', 'hand-over', handedOver, '--to', 'Kim', ...open]);
  const old = await copied(first, join(root, 'old'));
  await withoutSigning(old);
  return { plain, locked, early: first, handedOver, newer, old, capture: second, deviceId: record.deviceId, deviceFile };
}

/** Removes everything the tests made. */
export function removeBases(): void {
  for (const worker of idle.splice(0)) void worker.terminate();
  if (root === '') return;
  if (process.platform !== 'win32') rights(root, 0o700);
  rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
}

/** What a run gets besides the usual. */
export interface Extra extends Partial<Omit<Plan, 'args' | 'env' | 'places' | 'secrets'>> {
  readonly lang?: 'de' | 'en';
  readonly json?: boolean;
  readonly env?: Readonly<Record<string, string>>;
  /** Options that protect the new case, in place of the key shares. */
  readonly protect?: readonly string[];
  /** Options that open the original, in place of the key shares of the usual cases. */
  readonly open?: readonly string[];
}

/** Where the target, the key shares and the original lie in a run's folder, if not in the usual places. */
export interface Where {
  readonly original?: string;
  readonly target?: string;
  readonly shares?: string;
}

/** The options for a case that only two of three key shares open, written to that folder as it is spelled. */
export const sharesTo = (folder: string): string[] => ['--shares', '2', '--plain-shares', String(SHARE_COUNT), '--shares-out', folder, '--variant', 'B'];

/**
 * What: One folder for one command, with everything the command reads or
 *   writes in it, and the ways to run it there.
 * Why: Runs side by side must not meet, and the state of the whole folder is
 *   what is compared.
 * Security/quality: The target lies two missing folders deep and the key
 *   shares one, so folders the run makes itself count, too.
 */
export class Place {
  readonly folder: string;
  readonly temp: string;
  readonly command: Command;
  readonly places: Places;
  readonly target: string;
  readonly shares: string;

  private constructor(command: Command, folder: string, where: Where) {
    this.command = command;
    this.folder = folder;
    this.temp = join(folder, 'tmp');
    this.target = join(folder, where.target ?? join('cases', 'deep', 'new'));
    this.shares = join(folder, where.shares ?? join('handout', 'shares'));
    this.places = { target: this.target, shares: this.shares, ...(command === 'init' ? {} : { original: join(folder, where.original ?? 'original') }) };
  }

  /** A new folder with a copy of "from" as the original. */
  static async make(command: Command, from: string, where: Where = {}): Promise<Place> {
    count += 1;
    const place = new Place(command, join(root, `run-${count}`), where);
    for (const d of [place.folder, place.temp, join(place.folder, 'home')]) mkdirSync(d);
    if (place.places.original !== undefined) await copied(from, place.places.original);
    return place;
  }

  /** The original; throws for "case init", which has none. */
  get original(): string {
    if (this.places.original === undefined) throw new Error('case init has no original');
    return this.places.original;
  }

  /** The plan for the command with its usual options: the new case opens with two of three key shares only (variant B). */
  plan(extra: Extra = {}): Plan {
    const { lang = 'en', json, env, protect, open = opening, ...events } = extra;
    const what = this.command === 'init' ? ['init', this.target, '--title', TITLE] : [this.command, this.original, this.target, ...(this.command === 'rekey' ? open : [])];
    const keys = protect ?? sharesTo(this.shares);
    return { args: ['case', ...what, ...keys, ...QUIET, '--lang', lang, ...(json === true ? ['--json'] : [])], env: variables(join(this.folder, 'home'), this.temp, env), places: this.places, secrets: SECRET_WORDS, sharesCopy: join(root, `copy-${count += 1}.jsonl`), ...events };
  }

  run(extra: Extra = {}): Promise<Report> {
    return inWorker(this.plan(extra));
  }

  stop(extra: Extra, signal: NodeJS.Signals = 'SIGINT', further: Further = []): Promise<Stopped> {
    return inProcess(this.plan(extra), signal, further);
  }

  /** The plan for any other command in this folder. */
  private otherPlan(args: readonly string[], extra: Extra): Plan {
    const { lang = 'en' } = extra;
    return { ...this.plan(extra), args: [...args, ...QUIET, '--lang', lang, ...(extra.json === true ? ['--json'] : [])] };
  }

  /** Runs any other command in this folder. */
  other(args: readonly string[], extra: Extra = {}): Promise<Report> {
    return inWorker(this.otherPlan(args, extra));
  }

  /** Runs any other command in this folder in a process of its own and stops it (see stop). */
  stopOther(args: readonly string[], extra: Extra, signal: NodeJS.Signals = 'SIGINT'): Promise<Stopped> {
    return inProcess(this.otherPlan(args, extra), signal, []);
  }

  /** Moves this folder's original to another place, for a target with a case in it. */
  moveTo(path: string): void {
    mkdirSync(dirname(path), { recursive: true });
    renameSync(this.original, path);
  }

  state(): Record<string, string> {
    return stateOf(this.folder);
  }

  /** The names of the key shares that are there. */
  shareFiles(): string[] {
    return existsSync(this.shares) ? readdirSync(this.shares).filter((n) => /^(?!\._).*-share-\d+-of-\d+\.json$/u.test(n)).sort() : [];
  }

  /** What a message says besides paths, so a number in a path is not taken for one in the text. */
  words(text: string): string {
    return text.replaceAll(this.target, '<target>').replaceAll(this.shares, '<shares>').replaceAll(this.places.original ?? join(this.folder, 'original'), '<original>').replaceAll(this.folder, '<folder>');
  }

  /** Shows that everything is as before, down to rights and hidden files. */
  unchanged(before: Record<string, string>, why: string): void {
    const now = this.state();
    assert.deepEqual(changes(before, now), [], why);
  }

  /** Shows that the new case is whole and opens with any two key shares, and that no plain text is left. */
  async finished(why: string, shares: readonly number[] = [1, SHARE_COUNT]): Promise<void> {
    assert.equal(existsSync(join(this.target, '.incomplete')), false, `${why}: the marker is gone`);
    assert.deepEqual(readdirSync(this.target).filter((n) => n.startsWith('.ptp-move-')), [], `${why}: no working folder is left`);
    assert.equal((await checkSeal(this.target)).ok, true, `${why}: the new case passes its check`);
    assert.deepEqual(readdirSync(this.temp), [], `${why}: no plain text is left`);
    const files = this.shareFiles();
    assert.equal(files.length, SHARE_COUNT, `${why}: every key share is there`);
    const to = join(root, `opened-${count += 1}`);
    await openCase(this.target, to, { shares: shares.map((i) => readFileSync(join(this.shares, files[i - 1] as string), 'utf8')) });
    rmSync(to, { recursive: true });
    if (this.places.original !== undefined) assert.equal(existsSync(join(this.original, '.lock')), false, `${why}: the original is not locked any more`);
  }
}

/** Number of lines in an encrypted case's seal. */
export function sealLines(dir: string): number {
  return readFileSync(join(dir, 'seal.jsonl'), 'utf8').split('\n').filter((l) => l !== '').length;
}

/** The step that takes away the target's marker: from then on the case counts as placed. */
export function lastStep(r: Report, place: Place): number {
  const mark = join(place.target, '.incomplete');
  const step = r.steps.find((s) => /^(?:rm|unlink)/u.test(s.name) && s.path === mark);
  assert.ok(step !== undefined, 'the run takes the marker away in a step of its own');
  return step.n;
}

/** The act of putting a newer copy of the original in its place. */
export function putNewer(from: string, place: Place): Act {
  return { kind: 'overlay', from, to: place.original };
}

/** The same, but the seal and its signature are still on their way: only the other files have arrived, or of these only those in one folder. */
export function putHalf(from: string, place: Place, folder = ''): Act {
  return { ...putNewer(from, place), kind: 'overlay', from, to: place.original, without: `^(?:seal\\.jsonl|signatures/|(?!${folder}))` };
}
