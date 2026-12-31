/**
 * The OCFL storage of an unencrypted case: where the case log, each
 * capture and each chain of custody live, and how they are read and
 * extended.
 *
 * What: Opens a case stored as an OCFL 1.1 storage root ("ocfl/" next to
 *   case.json) and gives the case log as lines, each capture as a read-only
 *   source (with its chain of custody and side files), and one way to add
 *   a step (a version of one object).
 * Why: The case is stored in an open, well described format that other
 *   tools can check; the commands of this tool read and write it only
 *   through this module, so the layout is defined in one place.
 * Security/quality:
 *   - Logical paths follow fixed patterns; names come from checked
 *     identifiers and folder names only.
 *   - Every file read is checked against its digest (see ocfl.ts).
 *   - Segments (one case log line, one chain line per file) must be
 *     numbered without gaps; a gap or extra number is an error, never
 *     skipped.
 */

import { join } from 'node:path';
import { custodyFileName, custodyStampFolder, headFiles, isBundleFolderName, MAX_EVENT_STAMPS, ocflDigest, type CaseMember, type OcflInventory } from '@print-to-pdf/core';
import { CaseError } from './caseformat.ts';
import type { CaptureSource, SideReader } from './check.ts';
import { activeDevice, deviceRecordName, lineSignatureName, signLine } from './device.ts';
import { addVersion, DamagedStepError, finishVersion, NewerStepsError, OCFL_FOLDER, OcflError, readHeadFile, readObject, STAGING_FOLDER, UnreadableError, type VersionSteps } from './ocfl.ts';
import { readPlainText } from './plainfile.ts';

/** Value of "layout" in case.json for cases stored in OCFL. */
export const OCFL_LAYOUT = 'ocfl-1.1';
/** Name of the explanatory text next to the storage root. */
export const CASE_README = 'AKTE.txt';

/** The parts of case.json the store needs. */
export interface StoredCaseInfo {
  readonly caseId: string;
  readonly layout: typeof OCFL_LAYOUT;
  /** UUID of the case log's object. */
  readonly logObject: string;
}

/**
 * What: Logical paths allowed in the case log's object.
 * Why: Anything else (a copy of a line, a note among the stamps) must be
 *   refused when writing and reported when checking.
 * Security/quality: Fixed patterns of numbers and device UUIDs only.
 */
export function isLogObjectPath(path: string): boolean {
  return /^log\/[1-9][0-9]{0,8}\.jsonl$|^stamps\/[1-9][0-9]{0,8}(\.[2-9]|\.late)?\.tsr$|^device-signatures\/([1-9][0-9]{0,8}\.dsig|device-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json)$|^signatures\/[1-9][0-9]{0,8}\.json$/u.test(path);
}

/**
 * What: Logical paths allowed in a capture's object.
 * Why: Same reason; the capture folder is flat, so nothing nests in it.
 * Security/quality: The folder name must be the member's; files directly
 *   in it, its private record, and chain files of fixed form.
 */
export function isCaptureObjectPath(path: string, folder: string): boolean {
  if (path === `${folder}_private.json`) return true;
  if (path.startsWith(`${folder}/`)) return !path.slice(folder.length + 1).includes('/');
  return /^custody\/([1-9][0-9]{0,8}\.json|[1-9][0-9]{0,8}(\.[2-9]|\.late)?\.tsr|[1-9][0-9]{0,8}\.dsig|device-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json)$/u.test(path);
}

/**
 * What: OCFL identifier of an object from its UUID.
 * Why: Objects are named "urn:uuid:<uuid>".
 * Security/quality: Plain concatenation of a checked UUID.
 */
export function objectId(uuid: string): string {
  return `urn:uuid:${uuid}`;
}

/**
 * What: Tells whether a folder holds a case stored in OCFL.
 * Why: Commands pick the storage by what case.json says.
 * Security/quality: Reads case.json only; any problem means "no".
 */
export async function isOcflCase(dir: string): Promise<boolean> {
  try {
    const info = JSON.parse(await readPlainText(join(dir, 'case.json'))) as { layout?: unknown };
    return info.layout === OCFL_LAYOUT;
  } catch {
    return false;
  }
}

/**
 * What: Logical path of case log line `seq`.
 * Why: One file per line, so no stored file ever needs to change.
 * Security/quality: Positive integers only.
 */
export function logLinePath(seq: number): string {
  if (!Number.isInteger(seq) || seq < 1) throw new RangeError('Bad line number');
  return `log/${seq}.jsonl`;
}

/**
 * What: Logical path of chain line `seq` in a capture object.
 * Why: As for the case log.
 * Security/quality: Positive integers only.
 */
export function chainLinePath(seq: number): string {
  if (!Number.isInteger(seq) || seq < 1) throw new RangeError('Bad line number');
  return `custody/${seq}.json`;
}

/**
 * What: Reads numbered one-line segments ("<prefix>/<n>.<ending>") of a
 *   head state in order.
 * Why: The case log and each chain are kept as one file per line, so a
 *   new line is a new file and nothing stored has to change.
 * Security/quality: Numbers must run 1…n without a gap; each segment must
 *   hold exactly one line ending in a line break.
 */
async function segments(read: (path: string) => Promise<Uint8Array | undefined>, paths: readonly string[], prefix: string, ending: string): Promise<string[]> {
  const pattern = new RegExp(`^${prefix}/([1-9][0-9]{0,8})\\.${ending}$`, 'u');
  const numbers = paths.map((p) => pattern.exec(p)).filter((m): m is RegExpExecArray => m !== null).map((m) => Number(m[1])).sort((a, b) => a - b);
  const lines: string[] = [];
  for (const [i, n] of numbers.entries()) {
    if (n !== i + 1) throw new OcflError(`${prefix}: line ${i + 1} missing`);
    const bytes = await read(`${prefix}/${n}.${ending}`);
    const text = bytes === undefined ? '' : new TextDecoder().decode(bytes);
    if (!text.endsWith('\n') || text.slice(0, -1).includes('\n') || text.length < 2) throw new OcflError(`${prefix}/${n}.${ending}: not one line`);
    lines.push(text.slice(0, -1));
  }
  return lines;
}

/**
 * What: The stamp files of one line under a folder prefix ("stamps/" for
 *   the case log, "custody/" for a chain).
 * Why: Stamps of a step go into the same version as its line.
 * Security/quality: Names from numbers only; at most MAX_EVENT_STAMPS.
 */
export function stampFiles(prefix: string, seq: number, got: { readonly response: Uint8Array; readonly extra?: readonly Uint8Array[] } | undefined): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  if (got === undefined) return out;
  out.set(`${prefix}${seq}.tsr`, got.response);
  for (const [i, extra] of (got.extra ?? []).slice(0, MAX_EVENT_STAMPS - 1).entries()) out.set(`${prefix}${seq}.${i + 2}.tsr`, extra);
  return out;
}

/**
 * What: The device signature (and the device's record) of one line under
 *   a folder prefix, if this run has a device key.
 * Why: Lines written in a case name their device and carry its signature
 *   in the same version.
 * Security/quality: About 2.5 seconds per line (SLH-DSA-128s).
 */
export function deviceFiles(prefix: string, seq: number, line: string): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  const key = activeDevice();
  if (key === undefined) return out;
  out.set(`${prefix}${lineSignatureName(seq)}`, new TextEncoder().encode(`${JSON.stringify(signLine(key, line))}\n`));
  out.set(`${prefix}${deviceRecordName(key.record.deviceId)}`, new TextEncoder().encode(`${JSON.stringify(key.record, null, 2)}\n`));
  return out;
}

/**
 * What: Runs a step on the storage and gives three errors the case's own
 *   reason: a begun step that is not whole ("step-damaged"), a root inventory
 *   further behind ("newer-steps"), and what cannot be read ("unreadable").
 * Why: Each needs other advice: a backup, waiting for a sync, or a look at
 *   the read rights.
 * Security/quality: Every other error passes unchanged.
 */
async function namingDamage<T>(step: Promise<T>): Promise<T> {
  try {
    return await step;
  } catch (error) {
    if (error instanceof DamagedStepError) throw new CaseError('step-damaged', error.message);
    if (error instanceof NewerStepsError) throw new CaseError('newer-steps', error.folder);
    throw error instanceof UnreadableError ? new CaseError('unreadable', error.path) : error;
  }
}

/** An opened case store. */
export class CaseStore {
  readonly dir: string;
  readonly root: string;
  readonly staging: string;
  readonly info: StoredCaseInfo;

  private constructor(dir: string, info: StoredCaseInfo) {
    this.dir = dir;
    this.root = join(dir, OCFL_FOLDER);
    this.staging = join(dir, STAGING_FOLDER);
    this.info = info;
  }

  /**
   * What: Opens the store of a case folder.
   * Why: Entry point for every command on a case stored in OCFL.
   * Security/quality: case.json must name the OCFL layout and two UUIDs.
   */
  static async open(dir: string): Promise<CaseStore> {
    const info = JSON.parse(await readPlainText(join(dir, 'case.json'))) as Partial<StoredCaseInfo>;
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
    if (info.layout !== OCFL_LAYOUT || typeof info.caseId !== 'string' || !uuid.test(info.caseId) || typeof info.logObject !== 'string' || !uuid.test(info.logObject)) throw new OcflError(`${dir}: not a case stored in OCFL`);
    return new CaseStore(dir, { caseId: info.caseId, layout: OCFL_LAYOUT, logObject: info.logObject });
  }

  /**
   * What: Inventory of the case log's object (undefined before the first
   *   line).
   * Why: Readers start from it.
   * Security/quality: Checked by readObject; a reader never finishes or
   *   changes anything.
   */
  async logInventory(): Promise<OcflInventory | undefined> {
    return readObject(this.root, objectId(this.info.logObject), this.staging);
  }

  /**
   * What: The case log as lines, and a reader for its other files
   *   (stamps, device signatures, statements).
   * Why: The case log is the backbone of every check.
   * Security/quality: See segments(); every read is digest-checked.
   */
  async log(): Promise<{ lines: string[]; names: string[]; read: (path: string) => Promise<Uint8Array | undefined>; head: string | null }> {
    const id = objectId(this.info.logObject);
    const inventory = await this.logInventory();
    if (inventory === undefined) return { lines: [], names: [], read: () => Promise.resolve(undefined), head: null };
    const names = [...headFiles(inventory).keys()];
    const read = (path: string) => readHeadFile(this.root, id, inventory, path);
    return { lines: await segments(read, names, 'log', 'jsonl'), names, read, head: inventory.head };
  }

  /**
   * What: Adds one step to the case log's object.
   * Why: Each case log line, with its stamps, signatures and statement, is
   *   one version, so all of it appears at once.
   * Security/quality: See addVersion and VersionSteps.
   */
  async commitLog(files: ReadonlyMap<string, Uint8Array>, now: Date, expectHead?: string | null, steps?: VersionSteps): Promise<void> {
    for (const p of files.keys()) if (!isLogObjectPath(p)) throw new OcflError(`not a case log file: ${p}`);
    await namingDamage(addVersion(this.root, objectId(this.info.logObject), files, now, this.staging, expectHead, steps));
  }

  /**
   * What: Finishes what a stopped run left begun in the case log, or in the
   *   object of a capture.
   * Why: Every step that writes must see all that is already stored.
   * Security/quality: See finishVersion; writes nothing if nothing is begun.
   */
  async finish(captureId?: string): Promise<boolean> {
    return namingDamage(finishVersion(this.root, objectId(captureId ?? this.info.logObject), this.staging));
  }

  /**
   * What: Inventory of a capture's object, if the case holds it.
   * Why: Readers start from it.
   * Security/quality: As logInventory.
   */
  async captureInventory(captureId: string): Promise<OcflInventory | undefined> {
    return readObject(this.root, objectId(captureId), this.staging);
  }

  /**
   * What: Adds one step to a capture's object (making it on the first).
   * Why: Taking a capture in, each chain line, and late stamps.
   * Security/quality: See addVersion.
   */
  async commitCapture(captureId: string, files: ReadonlyMap<string, Uint8Array>, now: Date, expectHead?: string | null): Promise<void> {
    await namingDamage(addVersion(this.root, objectId(captureId), files, now, this.staging, expectHead));
  }

  /**
   * What: The chain of custody of a capture in the case, as lines.
   * Why: Chains are one file per line in the capture's object.
   * Security/quality: See segments().
   */
  async chain(captureId: string): Promise<string[]> {
    const inventory = await this.captureInventory(captureId);
    if (inventory === undefined) return [];
    return segments((p) => readHeadFile(this.root, objectId(captureId), inventory, p), [...headFiles(inventory).keys()], 'custody', 'json');
  }

  /**
   * What: A member of the case as a capture source: its folder's files,
   *   and next to it the chain of custody (assembled from its lines), the
   *   stamp folder and the private record, under the names the folder
   *   layout uses.
   * Why: The capture check, search and report read captures through this
   *   one interface, whatever the storage.
   * Security/quality: The manifest must be the one the case log names;
   *   only files directly in "<folder>/" are listed; side names are mapped
   *   by fixed rules only; reads are digest-checked.
   */
  async captureSource(member: CaseMember): Promise<CaptureSource> {
    if (!isBundleFolderName(member.folder)) throw new OcflError(`bad folder name ${member.folder}`);
    const id = objectId(member.captureId);
    const inventory = await this.captureInventory(member.captureId);
    if (inventory === undefined) throw new OcflError(`${member.folder}: not stored in the case`);
    const head = headFiles(inventory);
    // The capture is bound to the case log: its manifest must be the one
    // the log took in, so a capture rewritten whole is never read as it.
    const manifest = await readHeadFile(this.root, id, inventory, `${member.folder}/manifest.json`);
    if (manifest === undefined || (await ocflDigest(manifest)) !== member.manifestSha256) throw new OcflError(`${member.folder}: manifest differs from the one the case log took in`);
    const prefix = `${member.folder}/`;
    const names = [...head.keys()].filter((p) => p.startsWith(prefix) && !p.slice(prefix.length).includes('/')).map((p) => p.slice(prefix.length)).sort();
    const read = (path: string) => readHeadFile(this.root, id, inventory, path);
    const chainName = custodyFileName(member.folder);
    const stampPrefix = `${custodyStampFolder(member.folder)}/`;
    const side: SideReader = async (name) => {
      if (name === chainName) {
        const lines = await segments(read, [...head.keys()], 'custody', 'json');
        return lines.length === 0 ? undefined : new TextEncoder().encode(`${lines.join('\n')}\n`);
      }
      if (name.startsWith(stampPrefix) && !name.slice(stampPrefix.length).includes('/')) return read(`custody/${name.slice(stampPrefix.length)}`);
      if (name === `${member.folder}_private.json`) return read(name);
      return undefined;
    };
    return { id: member.folder, names, read: (file) => (/[/\\]/u.test(file) ? Promise.resolve(undefined) : read(`${prefix}${file}`)), side };
  }

  /**
   * What: Logical paths of a capture's object at its head.
   * Why: To find the next chain number and the files of stamps.
   * Security/quality: Read-only.
   */
  async captureNames(captureId: string): Promise<string[]> {
    const inventory = await this.captureInventory(captureId);
    return inventory === undefined ? [] : [...headFiles(inventory).keys()];
  }
}
