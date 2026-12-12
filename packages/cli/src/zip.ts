/**
 * What: Writes a ZIP archive from files held in memory.
 * Why: A WACZ file is a ZIP with a fixed layout. Writing ZIP needs only a
 *   few dozen lines with Node's own zlib (deflate and CRC-32), which is
 *   easier to review than another dependency.
 * Security/quality: Entry names are checked (see safeEntryName), so no
 *   "../" or absolute path can appear. Sizes are checked against the classic
 *   ZIP limit; larger archives are refused instead of being written broken.
 *   File times come from the capture, so the same input gives the same ZIP.
 */
import { crc32, deflateRawSync, inflateRawSync } from 'node:zlib';

/** One file for the archive. */
export interface ZipEntry {
  readonly name: string;
  readonly data: Uint8Array;
  /** Compress with deflate; off for data that is already compressed. */
  readonly deflate: boolean;
}

/**
 * What: Checks an entry name: segments separated by "/", none empty, none
 *   "." or "..", no backslash, colon or control characters.
 * Why: Names must never lead outside the folder they are unpacked into
 *   ("zip slip"), on any system (Windows treats backslash and colon
 *   specially).
 * Security/quality: Shared by writer and reader.
 */
export function safeEntryName(name: string, allowFolders: boolean): boolean {
  if (name === '' || name.length > 255 || /[\u0000-\u001f\u007f\\:*?"<>|]/u.test(name)) return false;
  const segments = name.split('/');
  if (!allowFolders && segments.length > 1) return false;
  return segments.every((part) => part !== '' && part !== '.' && part !== '..' && part.trim() === part);
}

/** Largest size the classic ZIP format can describe. */
const LIMIT = 0xffff_fffe;

/**
 * What: Converts a date to the MS-DOS time and date fields of ZIP.
 * Why: ZIP stores local file times in this old format.
 * Security/quality: Uses UTC so results do not depend on the machine's zone.
 */
function dosTime(date: Date): { time: number; day: number } {
  const year = Math.max(1980, date.getUTCFullYear());
  return {
    time: (date.getUTCHours() << 11) | (date.getUTCMinutes() << 5) | Math.floor(date.getUTCSeconds() / 2),
    day: ((year - 1980) << 9) | ((date.getUTCMonth() + 1) << 5) | date.getUTCDate(),
  };
}

/**
 * What: Builds the ZIP bytes.
 * Why: Used for WACZ packages.
 * Security/quality: File names are stored as UTF-8 (flag bit 11). Throws if
 *   the archive would exceed classic ZIP limits.
 */
export function buildZip(entries: readonly ZipEntry[], date: Date): Uint8Array {
  const { time, day } = dosTime(date);
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    if (!safeEntryName(entry.name, true)) throw new TypeError(`Bad ZIP entry name ${entry.name}`);
    const name = Buffer.from(entry.name, 'utf8');
    const data = entry.deflate ? deflateRawSync(entry.data, { level: 9 }) : Buffer.from(entry.data);
    const crc = crc32(entry.data);
    if (entry.data.length > LIMIT || data.length > LIMIT || offset > LIMIT) throw new RangeError('Archive too large for ZIP');
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(entry.deflate ? 8 : 0, 8);
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(day, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(entry.deflate ? 8 : 0, 10);
    central.writeUInt16LE(time, 12);
    central.writeUInt16LE(day, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(entry.data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, name, data);
    centrals.push(central, name);
    offset += local.length + name.length + data.length;
  }
  const centralSize = centrals.reduce((sum, b) => sum + b.length, 0);
  if (offset + centralSize > LIMIT) throw new RangeError('Archive too large for ZIP');
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...locals, ...centrals, end]));
}

/** Most entries read from one archive. */
const MAX_READ_ENTRIES = 64;
/** Largest single entry read, uncompressed. */
const MAX_READ_BYTES = 1024 * 1024 * 1024;
/** Largest total of all entries, uncompressed. */
const MAX_TOTAL_BYTES = 4 * 1024 * 1024 * 1024;

/** An opened ZIP: entry names, and reading one entry at a time. */
export interface ZipArchive {
  readonly names: readonly string[];
  read(name: string): Uint8Array | undefined;
}

/**
 * What: Opens a ZIP made by this tool (classic ZIP, stored or deflated):
 *   reads the directory now, unpacks each entry only when asked.
 * Why: Lets "validate" and the index rebuild look inside capture ZIPs
 *   without unpacking them to disk, and without holding every entry in
 *   memory at once.
 * Security/quality: The archive is untrusted. Every position and size is
 *   checked against the buffer; names must pass safeEntryName; entry count,
 *   entry size and total size are capped; inflating stops at the declared
 *   size (no "zip bomb"); every CRC is checked when an entry is read.
 */
export function openZip(bytes: Uint8Array): ZipArchive {
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const end = buf.length - 22;
  if (end < 0 || buf.readUInt32LE(end) !== 0x06054b50) throw new Error('Not a ZIP file (or one with a comment)');
  const count = buf.readUInt16LE(end + 10);
  if (count > MAX_READ_ENTRIES) throw new Error('Too many entries');
  let at = buf.readUInt32LE(end + 16);
  let total = 0;
  const entries = new Map<string, { method: number; crc: number; size: number; raw: Buffer }>();
  for (let i = 0; i < count; i += 1) {
    if (at + 46 > buf.length || buf.readUInt32LE(at) !== 0x02014b50) throw new Error('Broken central directory');
    const method = buf.readUInt16LE(at + 10);
    const crc = buf.readUInt32LE(at + 16);
    const packed = buf.readUInt32LE(at + 20);
    const size = buf.readUInt32LE(at + 24);
    const nameLength = buf.readUInt16LE(at + 28);
    const extraLength = buf.readUInt16LE(at + 30);
    const commentLength = buf.readUInt16LE(at + 32);
    const local = buf.readUInt32LE(at + 42);
    const name = buf.subarray(at + 46, at + 46 + nameLength).toString('utf8');
    if (!safeEntryName(name, true) || entries.has(name)) throw new Error('Bad entry name');
    total += size;
    if (size > MAX_READ_BYTES || total > MAX_TOTAL_BYTES || (method !== 0 && method !== 8)) throw new Error('Unsupported or too large entry');
    if (local + 30 > buf.length || buf.readUInt32LE(local) !== 0x04034b50) throw new Error('Broken local header');
    const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
    if (start + packed > buf.length) throw new Error('Entry runs past the end');
    entries.set(name, { method, crc, size, raw: buf.subarray(start, start + packed) });
    at += 46 + nameLength + extraLength + commentLength;
  }
  return {
    names: [...entries.keys()],
    read(name) {
      const entry = entries.get(name);
      if (entry === undefined) return undefined;
      const data = entry.method === 8 ? inflateRawSync(entry.raw, { maxOutputLength: Math.max(entry.size, 1) }) : entry.raw;
      if (data.length !== entry.size || crc32(data) !== entry.crc) throw new Error(`Damaged entry ${name}`);
      return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    },
  };
}

/**
 * What: Reads all entries of a ZIP into memory.
 * Why: Used to compare a ZIP this tool has just written with its sources.
 * Security/quality: Same checks as openZip.
 */
export function readZip(bytes: Uint8Array): Map<string, Uint8Array> {
  const zip = openZip(bytes);
  return new Map(zip.names.map((name) => [name, zip.read(name) as Uint8Array]));
}
