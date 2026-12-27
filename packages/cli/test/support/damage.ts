/**
 * What: Helpers for the tests of damaged cases: one signed open case and one
 *   encrypted case, made with the same steps, the list of their files, the four
 *   kinds of damage, and "case check" as a user starts it.
 * Why: Disks, sticks and interrupted copies damage files in a few simple
 *   ways. The tests need the same steps for every file of both kinds of case.
 * Security/quality: Works only in folders the test names. The places of the
 *   damage are fixed, so a failure can be repeated. The settings folder used
 *   for checking has never seen the case, so no finding depends on what this
 *   device remembers; the recipient of a case has nothing else either.
 */
import './ownhome.ts';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { basename, join, sep } from 'node:path';
import { promisify } from 'node:util';
import { buildPdfDocumentInfo, evidenceForCapture, ocflObjectPath, type Capture } from '@print-to-pdf/core';
import { encryptCase } from '../../src/casecrypt.ts';
import { addCustodyEvent } from '../../src/custody.ts';
import { importCapture, initOcflCase, materialiseCase, ocflRecordChainHead, ocflRemoveOrNote, readOcflCase } from '../../src/ocflcase.ts';
import { run } from '../../src/run.ts';
import { saveBundle } from '../../src/writer.ts';

/** What happens to a file: its middle byte changes, its second half is lost, all of it is lost, or the file itself is. */
export const DAMAGES = ['flipped', 'half', 'empty', 'missing'] as const;
export type Damage = (typeof DAMAGES)[number];

/**
 * What: A case made for these tests, and the parts of its paths and
 *   messages that differ in every run.
 * Why: Expected messages are written with fixed words instead.
 * Security/quality: Sample text only, nothing from a real case.
 */
export interface SampleCase {
  readonly dir: string;
  /** Random text and the fixed word the tests use for it, in the order of replacing. */
  readonly names: ReadonlyArray<readonly [text: string, word: string]>;
}

/** What "case check" answered: the exit code and everything it wrote, with fixed words for random names. */
export interface Answer {
  readonly code: number;
  readonly text: string;
}

/**
 * What: Saves one small capture with the real writer.
 * Why: The case must hold the files a real capture has, not made-up ones.
 * Security/quality: No browser and no network; the time is fixed.
 */
async function capture(out: string): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 15, 9, 0, 0));
  const url = 'https://example.com/1';
  const pdf = new TextEncoder().encode('%PDF-1.7 sample');
  const docInfo = buildPdfDocumentInfo({ url, title: 'Page', retrievedAt: date, offsetMinutes: 60 });
  const c: Capture = { pdf, sha256: '', suggestedName: 'p.pdf', baseName: 'Page', url, finalUrl: url, title: 'Page', retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: pdf, notes: [], docInfo, articleBody: 'Text.' };
  return (await saveBundle(out, c, { pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/**
 * What: Makes an open case with one capture, a custody event of that capture
 *   and a note.
 * Why: Such a case holds every kind of file the tool writes without the
 *   network: several versions of both objects and a chain of custody.
 * Security/quality: Time-stamps are left out, because they need an
 *   authority.
 */
async function openCase(root: string, options: Parameters<typeof initOcflCase>[1]): Promise<{ dir: string; folder: string }> {
  const dir = join(root, 'open');
  await initOcflCase(dir, { title: 'Sample', ...options });
  const loose = await capture(join(root, 'loose'));
  await importCapture(dir, loose, { copied: true });
  await addCustodyEvent(join(dir, basename(loose)), { action: 'handed-over', target: 'Archive' }, new Date(), undefined, ocflRecordChainHead);
  await ocflRemoveOrNote(dir, 'note', { note: 'Checked.' });
  return { dir, folder: basename(loose) };
}

/**
 * What: Makes an open case below a folder and encrypts it.
 * Why: Runs in a process of its own (see sampleCases).
 * Security/quality: The passphrase protects nothing but sample text.
 */
export async function makeEncrypted(root: string): Promise<void> {
  const { dir } = await openCase(root, {});
  const exchange = join(root, 'exchange');
  await materialiseCase(dir, exchange);
  await encryptCase(exchange, join(root, 'encrypted'), { recipients: [], passphrase: 'burst swarm slender curve ability various' });
}

/**
 * What: Makes a signed open case, and an encrypted case, which is always
 *   signed, with the same steps.
 * Why: Making a signature takes seconds and keeps its process busy, so the
 *   encrypted case is made by a second process meanwhile.
 * Security/quality: Each case is made once; the tests copy it. The second
 *   process loads the module for its own home folder, too, and a failure
 *   there fails the tests.
 */
export async function sampleCases(root: string): Promise<{ open: SampleCase; encrypted: SampleCase }> {
  const locked = join(root, 'locked');
  await mkdir(locked);
  const script = `const { makeEncrypted } = await import(${JSON.stringify(import.meta.url)}); await makeEncrypted(${JSON.stringify(locked)});`;
  const second = promisify(execFile)(process.execPath, ['--input-type=module', '--eval', script]);
  const first = openCase(root, { signingPassphrase: 'sample-signing-passphrase', env: { ...process.env, PRINT_TO_PDF_CONFIG_DIR: join(root, 'settings-maker') } });
  const [{ dir, folder }] = await Promise.all([first, second]);
  const { store, members } = await readOcflCase(dir);
  const captureId = members[0]?.captureId;
  assert.ok(captureId !== undefined, 'the sample case holds a capture');
  const names: Array<readonly [string, string]> = [];
  for (const [word, id] of [['log', store.info.logObject], ['capture', captureId]] as const) {
    const urn = id.startsWith('urn:uuid:') ? id : `urn:uuid:${id}`;
    names.push([`ocfl/${await ocflObjectPath(urn)}`, `<${word}>`], [urn, `<${word} id>`]);
  }
  names.push([folder, '<folder>']);
  return { open: { dir, names }, encrypted: { dir: join(locked, 'encrypted'), names: [] } };
}

/**
 * What: Copies a case into a new folder.
 * Why: What is damaged is always a copy.
 * Security/quality: Refuses a folder that has files already, so two copies
 *   never mix.
 */
export async function copyOf(sample: SampleCase, dir: string): Promise<SampleCase> {
  await cp(sample.dir, dir, { recursive: true, errorOnExist: true, force: false });
  return { ...sample, dir };
}

/**
 * What: Every file of a case, as paths with "/", in a fixed order.
 * Why: The list comes from the disk, so a kind of file added later is
 *   damaged by the tests without anyone thinking of it.
 * Security/quality: Everything that is no folder counts, links too.
 */
export async function filesOf(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { recursive: true, withFileTypes: true });
  return entries.filter((e) => !e.isDirectory()).map((e) => join(e.parentPath, e.name).slice(dir.length + 1).split(sep).join('/')).sort();
}

/**
 * What: SHA-256 of every file of a case, by its path.
 * Why: Shows that nothing changed, was added or was lost.
 * Security/quality: Read from the disk every time.
 */
export async function hashesOf(dir: string): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  for (const file of await filesOf(dir)) out.set(file, createHash('sha256').update(await readFile(join(dir, file))).digest('hex'));
  return out;
}

/**
 * What: Replaces the random parts of a path or message by fixed words, and
 *   writes every path with "/".
 * Why: Expected messages can then name the damaged file exactly, on every
 *   system.
 * Security/quality: Only names of this sample are replaced; a message about
 *   another object or folder keeps its text and does not match.
 */
export function plainWords(sample: SampleCase, text: string): string {
  const slashes = (s: string): string => s.replaceAll('\\', '/');
  let out = slashes(text).replaceAll(slashes(sample.dir), '<case>');
  for (const [name, word] of sample.names) out = out.replaceAll(name, word);
  return out;
}

/**
 * What: Changes one bit: in the middle byte, or in the first byte of a
 *   given text.
 * Why: One wrong bit is the smallest damage there is.
 * Security/quality: The text must occur exactly once, so a test can neither
 *   change nothing nor change another place than the one it means.
 */
export function flip(good: Uint8Array, text?: string): Uint8Array {
  const at = text === undefined ? good.length >> 1 : Buffer.from(good).indexOf(text);
  assert.ok(at >= 0 && at < good.length, `nothing to change${text === undefined ? '' : `: ${text}`}`);
  if (text !== undefined) assert.equal(Buffer.from(good).indexOf(text, at + 1), -1, `more than one place: ${text}`);
  const bad = Uint8Array.from(good);
  bad[at] = (bad[at] as number) ^ 1;
  return bad;
}

/**
 * What: Damages one file in one of the four ways.
 * Why: The same damage for every file, in single files and in copies.
 * Security/quality: Refuses a file too short to be damaged, because a test
 *   of it would show nothing.
 */
export async function damage(path: string, how: Damage): Promise<void> {
  if (how === 'missing') return rm(path);
  const good = await readFile(path);
  assert.ok(good.length > 1, `${path} is too short to be damaged`);
  await writeFile(path, how === 'flipped' ? flip(good) : how === 'half' ? good.subarray(0, good.length >> 1) : '');
}

/**
 * What: Changes one file, runs an action and puts the file back.
 * Why: One copy serves many cases, which is much faster than a copy each.
 * Security/quality: The file is put back also when the action fails, so no
 *   case lives on the damage of the one before.
 */
export async function whileChanged<T>(path: string, change: (path: string) => Promise<unknown>, action: () => Promise<T>): Promise<T> {
  const good = await readFile(path);
  try {
    await change(path);
    return await action();
  } finally {
    await writeFile(path, good);
  }
}

/**
 * What: Runs "case check" on a case, in English, without the network.
 * Why: The exit code and the words the user sees are what counts, not only
 *   the result of an inner function.
 * Security/quality: Uses a settings folder next to the case that has never
 *   seen it. An error the command does not catch fails the test.
 */
export async function checkCommand(sample: SampleCase): Promise<Answer> {
  const lines: string[] = [];
  const env = { ...process.env, PRINT_TO_PDF_CONFIG_DIR: `${sample.dir}-settings` };
  const io = { out: (t: string) => lines.push(t), err: (t: string) => lines.push(t) };
  const code = await run(['case', 'check', sample.dir, '--lang', 'en', '--no-timestamp', '--no-device'], env, io);
  return { code, text: plainWords(sample, lines.join('\n')) };
}
