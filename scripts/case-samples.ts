/**
 * What: Makes the fixed sample cases in packages/cli/test/fixtures/cases: one
 *   ZIP archive each, with an encrypted case in "case/" and the keys that
 *   open it in "test-keys.json".
 * Why: Cases written by earlier versions must stay readable. Once the tool no
 *   longer writes a format or a kind of key, no new example can be made, so
 *   these are made once and kept. This file is the record of how.
 * Security/quality:
 *   - All content is invented; addresses lie under example.org. Clock, time
 *     zone and identifiers are fixed, and the archives hold no owner and no
 *     real time, so nothing of the machine gets in.
 *   - The keys are new, made only for these samples, protect nothing and say
 *     so. They are random, so a second run gives other archives with the
 *     same case identifiers and roots.
 *   - Nothing is downloaded and nothing overwritten: an archive that exists
 *     stops the run.
 *
 * Usage: node scripts/case-samples.ts <folder> [sample ...]
 *   Without names, all samples are made. One source comes from outside:
 *   PRINT_TO_PDF_0_18_DIR  unpacked source of version 0.18.0 (git archive
 *     v0.18.0) with its packages installed (npm ci), for both
 */
import '../packages/cli/test/support/ownhome.ts';
import crypto from 'node:crypto';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join, relative, resolve, sep } from 'node:path';
import { mock } from 'node:test';
import { pathToFileURL } from 'node:url';
import { generateHybridIdentity, identityToRecipient } from 'age-encryption';
import * as todayCore from '@print-to-pdf/core';
import type * as todayCase from '../packages/cli/src/case.ts';
import type * as todayWriter from '../packages/cli/src/writer.ts';

/** The parts of the tool that make a plain case, as an earlier version has them. */
interface Tool {
  readonly core: Pick<typeof todayCore, 'buildPdfDocumentInfo' | 'evidenceForCapture'>;
  readonly cases: Pick<typeof todayCase, 'initCase' | 'addToCase'>;
  readonly writer: Pick<typeof todayWriter, 'saveBundle'>;
}

/** What "test-keys.json" says, besides the note. */
interface Keys {
  readonly passphrase: string;
  /** Secret keys of the person and the share holders, if there are any. */
  readonly secrets: readonly string[];
}

const NOTE = 'TEST KEYS. Made only for this sample case with invented content. They protect nothing; never use them for anything else.';

/**
 * What: Fixes time zone, clock and identifiers for one sample.
 * Why: The case log holds times with their offset. With fixed values the
 *   case identifier and the Merkle root are the same in every run, so the
 *   tests can name them.
 * Security/quality: Only identifiers are fixed, never key material: keys
 *   come from randomBytes and getRandomValues, which stay as they are.
 */
function fixTrace(sample: number): void {
  process.env['TZ'] = 'UTC';
  mock.timers.reset();
  mock.timers.enable({ apis: ['Date'], now: Date.UTC(2026, 11, 1, 10, 0, 0) });
  let n = 0;
  const next = (): ReturnType<typeof crypto.randomUUID> => {
    n += 1;
    return `${String(sample).padStart(8, '0')}-0000-4000-8000-${String(n).padStart(12, '0')}`;
  };
  crypto.randomUUID = next;
  syncBuiltinESMExports();
  globalThis.crypto.randomUUID = next;
}

/**
 * What: Moves the fixed clock on by some minutes.
 * Why: The steps of a sample have different times, as in a real case.
 * Security/quality: Never the real time, so none gets into a sample.
 */
function later(minutes: number): void {
  mock.timers.setTime(Date.now() + minutes * 60_000);
}

/**
 * What: Saves one invented capture with the tool's own writer.
 * Why: A sample must hold what a real capture holds, not a stand-in.
 * Security/quality: No network; address and text are made up here.
 */
async function capture(tool: Tool, folder: string, n: number): Promise<string> {
  await mkdir(folder, { recursive: true });
  later(1);
  const at = new Date();
  const url = `https://example.org/invented/${n}`;
  const title = `Invented page ${n}`;
  const pdf = new TextEncoder().encode(`%PDF-1.7\n% invented content ${n}\n`);
  const c: todayCore.Capture = {
    pdf, sha256: '', suggestedName: `page${n}.pdf`, baseName: `Page${n}`, url, finalUrl: url, title, retrievedAt: at, offsetMinutes: 0,
    pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: pdf, notes: [], docInfo: tool.core.buildPdfDocumentInfo({ url, title, retrievedAt: at, offsetMinutes: 0 }),
    articleBody: `Invented text ${n}.`,
  };
  return (await tool.writer.saveBundle(folder, c, { pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => tool.core.evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => at } })).folder;
}

/**
 * What: Makes a plain case with two invented captures and a note for each.
 * Why: Every sample locks such a case; the given version makes it, so it is
 *   as old as the format it goes into.
 * Security/quality: Only invented content, only in the private work folder.
 */
async function plainCase(tool: Tool, work: string): Promise<string> {
  const dir = join(work, 'plain');
  await tool.cases.initCase(dir, { title: 'Invented sample case' });
  for (const n of [1, 2]) {
    const folder = await capture(tool, join(work, 'loose'), n);
    later(1);
    await tool.cases.addToCase(dir, folder, { note: `invented note ${n}` });
  }
  later(1);
  return dir;
}

/**
 * What: Makes a new passphrase of 128 random bits.
 * Why: Each sample has one of its own; the start "sample-" shows what it is.
 * Security/quality: From the system's random source, so it is no passphrase
 *   anyone uses, even though it is public later.
 */
const passphrase = (): string => `sample-${crypto.randomBytes(16).toString('hex')}`;

/**
 * What: Gives the folder of a source from outside, named by a variable.
 * Why: Earlier versions are not part of the repository, and this script
 *   downloads nothing.
 * Security/quality: Without the variable the run stops and names it; there is
 *   no other place it would look in.
 */
function outside(variable: string): string {
  const dir = process.env[variable];
  if (dir === undefined || dir === '') throw new Error(`${variable} is not set (see the start of this file).`);
  return resolve(dir);
}

/**
 * What: Loads the parts of version 0.18.0 that make and encrypt a case.
 * Why: Only that version ever wrote the first encrypted format.
 * Security/quality: The folder must say it is version 0.18.0; another version
 *   would silently make a sample of another format.
 */
async function version018(): Promise<{ tool: Tool; encrypt: (plain: string, target: string, options: { recipients: string[]; passphrase: string; shares?: { k: number; holders: string[]; variant: 'A' } }) => Promise<unknown> }> {
  const source = outside('PRINT_TO_PDF_0_18_DIR');
  const version = (JSON.parse(await readFile(join(source, 'package.json'), 'utf8')) as { version?: string }).version;
  if (version !== '0.18.0') throw new Error(`PRINT_TO_PDF_0_18_DIR holds version ${version ?? '?'}.`);
  const load = async (file: string): Promise<unknown> => import(pathToFileURL(join(source, 'packages', file)).href);
  const tool: Tool = { core: await load('core/src/index.ts') as Tool['core'], cases: await load('cli/src/case.ts') as Tool['cases'], writer: await load('cli/src/writer.ts') as Tool['writer'] };
  const { encryptCase } = await load('cli/src/casecrypt.ts') as { encryptCase: Awaited<ReturnType<typeof version018>>['encrypt'] };
  return { tool, encrypt: encryptCase };
}

/** Makes one sample: writes the case into the given folder and returns its keys. */
type Maker = (work: string, dir: string) => Promise<Keys>;

/** Every sample with the number its identifiers start with. */
const SAMPLES: Readonly<Record<string, { readonly number: number; readonly make: Maker }>> = {
  // The first encrypted format, written by version 0.18.0 itself: a person,
  // a passphrase, and 2 of 3 key shares sealed to their holders.
  format1: { number: 7, make: async (work, dir) => {
    const { tool, encrypt } = await version018();
    const pass = passphrase();
    const secrets = await Promise.all(Array.from({ length: 4 }, () => generateHybridIdentity()));
    const [person, ...holders] = await Promise.all(secrets.map((s) => identityToRecipient(s))) as [string, ...string[]];
    await encrypt(await plainCase(tool, work), dir, { recipients: [person], passphrase: pass, shares: { k: 2, holders, variant: 'A' } });
    return { passphrase: pass, secrets };
  } },
  // The same format with a passphrase alone, so with a single recipient.
  'format1-passphrase': { number: 9, make: async (work, dir) => {
    const { tool, encrypt } = await version018();
    const pass = passphrase();
    await encrypt(await plainCase(tool, work), dir, { recipients: [], passphrase: pass });
    return { passphrase: pass, secrets: [] };
  } },
};

/**
 * What: Reads the files below a folder as archive entries in a fixed order.
 * Why: The order of a folder differs between systems.
 * Security/quality: Only plain files, with names relative to the folder, so
 *   no path of the computer gets into the archive.
 */
async function entriesOf(root: string): Promise<todayCore.ZipEntry[]> {
  const names = (await readdir(root, { recursive: true, withFileTypes: true })).filter((e) => e.isFile()).map((e) => relative(root, join(e.parentPath, e.name)).split(sep).join('/')).sort();
  return Promise.all(names.map(async (name) => ({ name, data: new Uint8Array(await readFile(join(root, name))), deflate: true })));
}

/**
 * What: Makes one sample in a work folder of its own and writes its archive.
 * Why: Same frame for all samples.
 * Security/quality: The work folder holds plain content and keys; it is
 *   private and always removed. The archive's writer stores a fixed time and
 *   neither owners nor rights.
 */
async function makeSample(name: string, out: string): Promise<string> {
  const file = join(out, `${name}.zip`);
  if (await stat(file).then(() => true, () => false)) throw new Error(`${name}.zip exists already.`);
  const sample = SAMPLES[name] as (typeof SAMPLES)[string];
  const work = await mkdtemp(join(tmpdir(), 'ptp-sample-'));
  try {
    fixTrace(sample.number);
    const archive = join(work, 'archive');
    await mkdir(archive);
    const keys = await sample.make(work, join(archive, 'case'));
    await writeFile(join(archive, 'test-keys.json'), `${JSON.stringify({ note: NOTE, ...keys }, null, 2)}\n`);
    const data = await todayCore.buildZip(await entriesOf(archive), new Date(0));
    await writeFile(file, data, { flag: 'wx' });
    return `${name}.zip ${data.length} bytes`;
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

const [folder, ...chosen] = process.argv.slice(2);
const unknown = chosen.filter((n) => !Object.hasOwn(SAMPLES, n));
if (folder === undefined || unknown.length > 0) {
  process.stderr.write(`Usage: node scripts/case-samples.ts <folder> [${Object.keys(SAMPLES).join('|')} ...]\n`);
  process.exit(2);
}
await mkdir(folder, { recursive: true });
for (const name of chosen.length === 0 ? Object.keys(SAMPLES) : chosen) process.stdout.write(`${await makeSample(name, resolve(folder))}\n`);
