/**
 * What: Writes a ZIP archive from files held in memory.
 * Why: A WACZ file is a ZIP with a fixed layout. Writing ZIP needs only a
 *   few dozen lines with Node's own zlib (deflate and CRC-32), which is
 *   easier to review than another dependency.
 * Security/quality: Only names made by this tool are written (no user
 *   paths), so no "../" can appear. Sizes are checked against the classic
 *   ZIP limit; larger archives are refused instead of being written broken.
 *   File times come from the capture, so the same input gives the same ZIP.
 */
import { crc32, deflateRawSync } from 'node:zlib';

/** One file for the archive. */
export interface ZipEntry {
  readonly name: string;
  readonly data: Uint8Array;
  /** Compress with deflate; off for data that is already compressed. */
  readonly deflate: boolean;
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
    const segments = entry.name.split('/');
    if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/u.test(entry.name) || segments.some((part) => part === '.' || part === '..')) {
      throw new TypeError(`Bad ZIP entry name ${entry.name}`);
    }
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
