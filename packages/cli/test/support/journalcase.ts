/**
 * What: Encrypted cases for the tests of steps that are cut short: one
 *   signed, one without a signature and one that can be given a signing key;
 *   and every state such a step can leave on disk when it is stopped.
 * Why: Making a case takes a second, copying one some milliseconds. Each
 *   test works on a copy, and each stopped state comes from one real run.
 * Security/quality: Test fixture only. Everything lies in one folder for
 *   temporary files that is removed at the end; keys are made for the run.
 *   Load this module first in a test file: it puts the fast signing in place
 *   before the tool is loaded.
 */
import './ownhome.ts';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { constants, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { after } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { type Plan, skipForcing, type Step, told, treeOf, watched } from './journalfs.ts';
import { sameNumbers } from './journalsame.ts';

export const tool = { ...(await import('../../src/casecrypt.ts')), ...(await import('../../src/casesign.ts')), ...(await import('../../src/casekeys.ts')) };
const { addToCase, initCase } = await import('../../src/case.ts');
const { saveBundle } = await import('../../src/writer.ts');
export const { run } = await import('../../src/run.ts');

export const JOURNAL = 'seal.pending.json';
export const SEAL = 'seal.jsonl';
export const LOCK = '.lock';
const PASS = 'long enough passphrase for the case key';

/** The folder of this test file. */
export const root = mkdtempSync(join(tmpdir(), 'ptp-journal-'));
after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

let folders = 0;
/** A new path in the folder of this test file. */
export const place = (name: string): string => join(root, `${++folders}-${name}`);

/** SHA-256 in hexadecimal digits. */
export const sha = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');

/** The lines of a seal. */
export const linesIn = (dir: string): string[] => readFileSync(join(dir, SEAL), 'utf8').split('\n').filter((l) => l !== '');

/** Saves one capture with the tool's own writer and gives back its folder. */
export async function capture(n: number): Promise<string> {
  const out = place('loose');
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 13, 9, 0, n));
  const url = `https://source.example/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `Page${n}`, url, finalUrl: url,
    title: `Page ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: `Page ${n}`, retrievedAt: date, offsetMinutes: 60 }),
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** Hashes a seal line's fields and gives back the line. */
const sealed = (body: Record<string, unknown>): string => JSON.stringify({ ...body, sha256: sha(JSON.stringify(body)) });

/** A seal line that follows the given ones, like the last of them but for the patch; its hash chain is right. */
export function forgeLine(lines: readonly string[], patch: Record<string, unknown>): string {
  const last = lines[lines.length - 1] as string;
  const body: Record<string, unknown> = { ...(JSON.parse(last) as Record<string, unknown>), ...patch, seq: lines.length + 1, prev: sha(last) };
  delete body['sha256'];
  return sealed(body);
}

/** Turns a case into one as made before signing keys existed. */
async function makeOld(dir: string, caseKey: string): Promise<void> {
  const ownFile = join(dir, 'casekey', 'case-recipient.age');
  const own = JSON.parse(new TextDecoder().decode(await tool.openWithKey(new Uint8Array(readFileSync(ownFile)), caseKey))) as { secret: string };
  const bare = await tool.lockWithKey(new TextEncoder().encode(own.secret), caseKey, true);
  writeFileSync(ownFile, bare);
  const info = JSON.parse(readFileSync(join(dir, 'case.json'), 'utf8')) as { encrypted: Record<string, unknown> };
  delete info.encrypted['signing'];
  writeFileSync(join(dir, 'case.json'), `${JSON.stringify(info, null, 2)}\n`);
  rmSync(join(dir, 'signatures'), { recursive: true });
  rmSync(join(dir, 'casekey', 'signing.age'));
  rmSync(join(dir, 'keys', 'casekey__signing.age.json'));
  const out: string[] = [];
  for (const line of linesIn(dir)) {
    const body = JSON.parse(line) as Record<string, unknown> & { files?: Record<string, string> };
    delete body['sha256'];
    if (body.files !== undefined) body.files = Object.fromEntries(Object.entries(body.files).filter(([n]) => !n.includes('signing')).map(([n, h]) => [n, n === 'casekey/case-recipient.age' ? sha(bare) : h]));
    body['prev'] = out.length === 0 ? null : sha(out[out.length - 1] as string);
    out.push(sealed(body));
  }
  writeFileSync(join(dir, SEAL), `${out.join('\n')}\n`);
}

/** The three steps that replace files in place. */
export type Kind = 'reseal' | 'unsigned' | 'upgrade';
export const KINDS: readonly Kind[] = ['reseal', 'unsigned', 'upgrade'];
/** The same in words, for the names of tests. */
export const WORDS: Readonly<Record<Kind, string>> = { reseal: 'reseal of a signed case', unsigned: 'reseal of an unsigned case', upgrade: 'adding a signing key' };

/** The cases every test copies. */
interface Bases {
  readonly dirs: Readonly<Record<Kind, string>>;
  readonly caseKey: string;
  readonly caseId: string;
}

/** Makes the cases once per test file. */
async function makeBases(): Promise<Bases> {
  const plain = place('plain');
  await initCase(plain, { title: 'Harbour' });
  await addToCase(plain, await capture(1), {});
  const first = place('first');
  const made = await tool.encryptCase(plain, first, { recipients: [], passphrase: PASS });
  const caseKey = new TextDecoder().decode(await tool.openWithKey(new Uint8Array(readFileSync(join(first, 'casekey', 'passphrase.age'))), PASS));
  const dirs = { reseal: place('signed'), unsigned: place('unsigned'), upgrade: place('old') };
  for (const dir of Object.values(dirs)) cpSync(first, dir, { recursive: true });
  await makeOld(dirs.unsigned, caseKey);
  await makeOld(dirs.upgrade, caseKey);
  for (const dir of Object.values(dirs)) await tool.appendToEncryptedCase(dir, await capture(2), {});
  await tool.signCase(dirs.reseal, { caseKeys: [caseKey] });
  return { dirs, caseKey, caseId: made.caseId };
}
export const bases = await makeBases();
/** The same cases once more, with an identifier and keys of their own. */
export const otherBases = (): Promise<Bases> => makeBases();
skipForcing(root);
/** What opens every case here. */
export const KEYS = { caseKeys: [bases.caseKey] };
export const KEY_FILE = place('case.key');
writeFileSync(KEY_FILE, bases.caseKey);

/** A copy of a folder at a new place. */
export function copyOf(dir: string): string {
  const to = place('case');
  cpSync(dir, to, { recursive: true, verbatimSymlinks: true, mode: constants.COPYFILE_FICLONE });
  return to;
}

/** Copies that are no longer needed, and the content they had at first, by the folder they were made from. */
const spares = new Map<string, { readonly tree: ReadonlyMap<string, string>; readonly free: string[] }>();

/**
 * What: Runs a check on a copy of a folder that never changes; a copy that is
 *   done with is used again, under a new name and with every file that
 *   differs put right.
 * Why: Copying and removing a case takes longer than most checks, and there
 *   are thousands of them.
 * Security/quality: Every file is compared by its content, so a copy starts
 *   exactly like the original. The name is new, as the tool remembers places
 *   while it runs. A copy on which a check failed is not used again.
 */
export async function onCopy(from: string, check: (dir: string) => Promise<void>): Promise<void> {
  const known = spares.get(from) ?? { tree: treeOf(from), free: [] };
  spares.set(from, known);
  const spare = known.free.pop();
  let dir: string;
  if (spare === undefined) dir = copyOf(from);
  else {
    dir = place('case');
    renameSync(spare, dir);
    const now = treeOf(dir);
    for (const [name, mark] of now) if (known.tree.get(name) !== mark) rmSync(join(dir, name), { recursive: true, force: true });
    for (const [name, mark] of known.tree) {
      if (now.get(name) === mark) continue;
      if (mark === 'folder') mkdirSync(join(dir, name), { recursive: true });
      else copyFileSync(join(from, name), join(dir, name), constants.COPYFILE_FICLONE);
    }
  }
  await check(dir);
  known.free.push(dir);
}

/** Runs the step of that kind. */
export async function doStep(kind: Kind, dir: string): Promise<unknown> {
  return kind === 'upgrade' ? tool.signCase(dir, KEYS, undefined, process.env, undefined, true) : tool.resealCase(dir, KEYS);
}

/**
 * What: The same, but with the same random numbers every time.
 * Why: Much faster when it is run many times (see journalsame.ts).
 * Security/quality: Never twice on the same case: the second step would look
 *   just like the first, and a test could not tell them apart. The waiting
 *   steps come from "doStep", so they always differ from this.
 */
export const doSameStep = (kind: Kind, dir: string): Promise<unknown> => sameNumbers(() => doStep(kind, dir));

/**
 * What: The number of a process that does not run: the highest one there can
 *   be, or that of a process that has just ended.
 * Why: The number of an ended process can be given to another one while the
 *   tests run; the highest one is practically never given at all.
 * Security/quality: Asked for with signal 0, which only looks and stops
 *   nothing. Only a clear "no such process" counts.
 */
const DEAD = ((): number => {
  const highest = 2_147_483_647;
  try {
    process.kill(highest, 0);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ESRCH') return highest;
  }
  return spawnSync(process.execPath, ['-e', '']).pid;
})();

/** Turns a lock that was left into the one of a process that has ended, as after a crash. */
export function crashed(dir: string): void {
  if (existsSync(join(dir, LOCK))) writeFileSync(join(dir, LOCK), `${JSON.stringify({ pid: DEAD, host: hostname(), at: new Date().toISOString(), id: randomUUID() })}\n`);
}

/** Puts the lock of a run on this computer into a case that goes on: the one that started this test. */
export const lockOfOthers = (dir: string): void => writeFileSync(join(dir, LOCK), `${JSON.stringify({ pid: process.ppid, host: hostname(), at: new Date().toISOString(), id: randomUUID() })}\n`);

/** One state a run leaves when it is stopped, and the step it was stopped after. */
export interface Stop {
  readonly dir: string;
  readonly where: string;
  readonly step: Step;
}

/**
 * What: Runs a command once and copies the case after every step that
 *   changed it, and once more with the data of that step cut in half.
 * Why: Each copy is what a crash at that moment leaves, so one run gives all
 *   of them.
 * Security/quality: States that are the same as the one before are left out.
 *   The lock in a copy is made that of a process that has ended.
 */
export async function stopsOf(dir: string, work: () => Promise<unknown>, plan: Plan = {}): Promise<{ stops: Stop[]; steps: readonly Step[]; error?: unknown }> {
  const stops: Stop[] = [];
  let seen = JSON.stringify([...treeOf(dir)]);
  const keep = (step: Step, half: boolean): void => {
    const now = JSON.stringify([...treeOf(dir)]);
    if (now === seen && !half) return;
    if (!half) seen = now;
    const copy = copyOf(dir);
    if (half) {
      const file = join(copy, step.path);
      const data = readFileSync(file);
      writeFileSync(file, data.subarray(0, Math.floor(data.length / 2)));
    }
    crashed(copy);
    stops.push({ dir: copy, where: `${half ? 'half way through' : 'after'} ${told(step)}`, step });
  };
  const ended = await watched(dir, {
    ...plan,
    after: (step) => {
      plan.after?.(step);
      if (step.kind === 'read') return;
      if (step.kind === 'data' && existsSync(join(dir, step.path))) keep(step, true);
      keep(step, false);
    },
  }, work);
  return { stops, steps: ended.steps, ...(ended.error === undefined ? {} : { error: ended.error }) };
}

/** The journal of a step, as it lies in the case. */
export interface Journal {
  readonly schema: string;
  readonly schemaVersion: number;
  readonly baseSha256: string;
  readonly sealText: string;
  readonly moves: ReadonlyArray<{ readonly from: string; readonly to: string; readonly sha256: string }>;
}

/** Everything known about one step that ran to its end. */
export interface Done {
  /** The case when the journal had just been put in place: nothing replaced yet. */
  readonly waiting: string;
  /** The case after the step. */
  readonly done: string;
  readonly journal: Journal;
  readonly stops: readonly Stop[];
  readonly steps: readonly Step[];
  /** The number of the step's seal line, which is also that of its signature. */
  readonly seq: number;
}

const known = new Map<Kind, Promise<Done>>();
/** Runs a step of that kind once and keeps what it left at every moment. */
export function doneOf(kind: Kind): Promise<Done> {
  const make = async (): Promise<Done> => {
    const dir = copyOf(bases.dirs[kind]);
    // This one run really forces its data to the disk; the many after it do not.
    skipForcing(undefined);
    const { stops, steps, error } = await stopsOf(dir, () => doStep(kind, dir)).finally(() => skipForcing(root));
    assert.equal(error, undefined, `${WORDS[kind]} without a fault`);
    const first = stops.find((s) => existsSync(join(s.dir, JOURNAL)));
    assert.ok(first !== undefined, 'the step writes a journal');
    const waiting = copyOf(first.dir);
    rmSync(join(waiting, LOCK), { force: true });
    const journal = JSON.parse(readFileSync(join(waiting, JOURNAL), 'utf8')) as Journal;
    return { waiting, done: dir, journal, stops, steps, seq: journal.sealText.split('\n').filter((l) => l !== '').length };
  };
  const made = known.get(kind) ?? make();
  known.set(kind, made);
  return made;
}

/** A copy of the waiting case in which the first "placed" files have their new names already. */
export async function waitingCase(kind: Kind, placed = 0): Promise<{ dir: string; done: Done }> {
  const done = await doneOf(kind);
  const dir = copyOf(done.waiting);
  for (const m of done.journal.moves.slice(0, placed)) {
    cpSync(join(dir, m.from), join(dir, m.to));
    rmSync(join(dir, m.from));
  }
  return { dir, done };
}

/** Puts back a file of the waiting case, as when it arrives late. */
export function arrives(done: Done, dir: string, name: string): void {
  rmSync(join(dir, name), { recursive: true, force: true });
  cpSync(join(done.waiting, name), join(dir, name));
}

/** Names of files that are only there while a step runs. */
export const tempsIn = (dir: string): string[] => [...treeOf(dir).keys()].filter((n) => n.endsWith('.tmp')).sort();
/** The new seals under their temporary names; no run may leave one unless it could not remove it. */
export const newSealsIn = (dir: string): string[] => tempsIn(dir).filter((n) => n.startsWith(`${SEAL}.`));

/** The case is whole and no step is left open. */
export async function assertWhole(dir: string, what: string): Promise<void> {
  const seal = await tool.checkSeal(dir);
  assert.equal(seal.ok, true, `${what}: ${seal.problem ?? ''}`);
  assert.notEqual(seal.pending, true, `${what}: a journal is left`);
  assert.ok(!existsSync(join(dir, JOURNAL)), `${what}: the journal is gone`);
}

/** The case is whole although its journal still lies there. */
export async function assertWholeButWaiting(dir: string, what: string): Promise<void> {
  const seal = await tool.checkSeal(dir);
  assert.equal(seal.ok, true, `${what}: ${seal.problem ?? 'not whole'}`);
  assert.equal(seal.pending, true, `${what}: the journal is reported`);
}

/**
 * What: Takes two captures and opens the case; all of it must go well.
 * Why: A case that only passes the check but takes nothing new is no use.
 * Security/quality: With "keyLate" one known false alarm is allowed: a
 *   signature or key file left by adding a signing key makes the case say,
 *   once a capture has come, that its key was removed. Then the key holder's
 *   command must put it right, and everything goes on.
 */
export async function assertUsable(dir: string, what: string, keyLate = false): Promise<void> {
  const before = (await tool.checkSeal(dir)).members;
  for (const n of [3, 4]) {
    const folder = await capture(n);
    const add = (): Promise<unknown> => tool.appendToEncryptedCase(dir, folder, {});
    await add().catch(async (error: unknown) => {
      if (!keyLate || (await tool.checkSeal(dir)).signature?.problem !== 'signing-removed') assert.fail(`${what}: capture ${n - 2}: ${String(error)}`);
      await tool.signCase(dir, KEYS, undefined, process.env, undefined, true).catch((again: unknown) => assert.fail(`${what}: adding the key again: ${String(again)}`));
      await assertWhole(dir, `${what}, key added again`);
      await add();
    });
  }
  assert.equal((await tool.openCase(dir, place('opened'), KEYS)).members, before + 2, what);
}

/** Runs a command line on a settings folder of its own, or on the given one; the exit code and both outputs as one text. */
export async function cli(args: readonly string[], lang: 'de' | 'en' = 'en', onError: (text: string) => void = () => undefined, settings = place('settings')): Promise<{ code: number; text: string }> {
  const lines: string[] = [];
  const env = { ...process.env, PRINT_TO_PDF_CONFIG_DIR: settings };
  const code = await run([...args, '--lang', lang, '--no-trusted-list', '--no-timestamp', '--no-device'], env, {
    out: (t) => void lines.push(t),
    err: (t) => {
      lines.push(t);
      onError(t);
    },
  });
  return { code, text: lines.join('\n') };
}

/** Changes the journal of a case. */
export function editJournal(dir: string, change: (j: Journal) => unknown): void {
  writeFileSync(join(dir, JOURNAL), JSON.stringify(change(JSON.parse(readFileSync(join(dir, JOURNAL), 'utf8')) as Journal)));
}

/** Copies every file of one state of a case over another, the seal last, as a program that syncs folders does. */
export function overlay(from: string, to: string, last = SEAL): void {
  const names = [...treeOf(from)].filter(([, mark]) => mark !== 'folder').map(([n]) => n).filter((n) => n !== last && n !== LOCK);
  for (const name of [...names, last]) {
    mkdirSync(join(to, name, '..'), { recursive: true });
    cpSync(join(from, name), join(to, name));
  }
}

/** Names of the signatures in a case. */
export const signaturesIn = (dir: string): string[] => (existsSync(join(dir, 'signatures')) ? readdirSync(join(dir, 'signatures')).sort() : []);

/** The part of the signing library's work that a stranger can do, too: a signature over a state of a case with any key. */
async function signAs(dir: string, secretKey: string, after: readonly string[], caseJson?: Uint8Array): Promise<void> {
  const snapshot = await tool.takeSnapshot(dir);
  const statement = tool.statementOf(bases.caseId, caseJson === undefined ? snapshot : { ...snapshot, caseJson }, after, '2026-12-13T10:00:00+01:00');
  await tool.storeStatement(dir, tool.signStatement(statement, secretKey));
}

/** Signs the waiting step's line with a key that is not the case's own. */
export async function signedByStranger(dir: string, journal: Journal): Promise<void> {
  await signAs(dir, tool.newSigningKey().secretKey, journal.sealText.split('\n').filter((l) => l !== ''));
}

/**
 * What: Puts a journal into a case without a signing key that gives it one
 *   of a stranger's, with everything that belongs to it.
 * Why: Whoever may write into the folder can do this; all hashes fit and the
 *   signature is good, so only the case's own key can tell.
 * Security/quality: The key's envelope is not one the case key opens; its
 *   text can be chosen to be unreadable, too.
 */
export async function strangersKey(dir: string, options: { readonly envelope?: string; readonly nameNoKey?: true } = {}): Promise<Journal> {
  const lines = linesIn(dir);
  const key = tool.newSigningKey();
  const info = JSON.parse(readFileSync(join(dir, 'case.json'), 'utf8')) as { encrypted: Record<string, unknown> };
  const signing = { alg: 'slh-dsa-sha2-128s', publicKey: key.publicKey };
  const caseJson = new TextEncoder().encode(`${JSON.stringify({ ...info, encrypted: { ...info.encrypted, ...(options.nameNoKey === true ? {} : { signing }) } }, null, 1)}\n`);
  const made: ReadonlyArray<readonly [string, Uint8Array]> = [
    ['casekey/signing.age', new TextEncoder().encode('a key of someone else')],
    ['keys/casekey__signing.age.json', new TextEncoder().encode(options.envelope ?? JSON.stringify({ schema: 'print-to-pdf/envelope', schemaVersion: 1, file: 'casekey/signing.age', recipients: [] }))],
    ['case.json', caseJson],
  ];
  const last = JSON.parse(lines[lines.length - 1] as string) as { files: Record<string, string> };
  const files = { ...last.files, ...Object.fromEntries(made.filter(([n]) => n !== 'case.json').map(([n, data]) => [n, sha(data)])) };
  const after = [...lines, forgeLine(lines, { reason: 'signing-key', files })];
  const moves = made.map(([to, data]) => {
    const from = `${to}.${randomUUID()}.tmp`;
    writeFileSync(join(dir, from), data);
    return { from, to, sha256: sha(data) };
  });
  await signAs(dir, key.secretKey, after, caseJson);
  const journal: Journal = { schema: 'print-to-pdf/case-pending', schemaVersion: 1, baseSha256: sha(readFileSync(join(dir, SEAL))), sealText: `${after.join('\n')}\n`, moves };
  writeFileSync(join(dir, JOURNAL), JSON.stringify(journal));
  return journal;
}

const foreign = new Map<Kind, Promise<string>>();
/**
 * What: A capture that another device adds to the case of that kind: calling
 *   what this gives back puts its files and its seal into a folder.
 * Why: A program that syncs folders does not ask for the lock, so such a
 *   capture can come in at any moment.
 * Security/quality: Only new files and the seal are copied, never one that
 *   the step replaces. It gives back the two new seal lines.
 */
export async function captureOfOthers(kind: Kind): Promise<(dir: string) => string[]> {
  const make = async (): Promise<string> => {
    const dir = copyOf(bases.dirs[kind]);
    await tool.appendToEncryptedCase(dir, await capture(9), {});
    return dir;
  };
  const made = foreign.get(kind) ?? make();
  foreign.set(kind, made);
  const from = await made;
  const base = treeOf(bases.dirs[kind]);
  const added = [...treeOf(from)].filter(([n, mark]) => mark !== 'folder' && !base.has(n)).map(([n]) => n);
  return (dir) => {
    for (const name of [...added, SEAL]) cpSync(join(from, name), join(dir, name));
    return linesIn(from).slice(-2);
  };
}

/** Whether a step writes into the new seal while it still has its temporary name. */
export const writesNewSeal = (step: Step): boolean => step.kind === 'data' && /^seal\.jsonl\..+\.tmp$/u.test(step.path);
