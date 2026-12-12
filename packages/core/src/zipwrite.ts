/**
 * What: Writes a ZIP archive from files held in memory, using only web
 *   standards (CompressionStream for deflate, own CRC-32), so it runs in
 *   Node and in the browser extension alike.
 * Why: A WACZ web archive is a ZIP with a fixed layout, and the extension
 *   has no Node modules. One shared writer keeps both front ends identical.
 * Security/quality: Entry names are checked (see safeEntryName), so no
 *   "../", absolute path or Windows-special character can appear. Sizes are
 *   checked against the classic ZIP limit; larger archives are refused
 *   instead of being written broken.
 */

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

/** CRC-32 lookup table (polynomial 0xEDB88320, as ZIP and gzip use). */
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

/**
 * What: Computes the CRC-32 checksum of bytes.
 * Why: ZIP stores it for every entry; readers use it to detect damage.
 * Security/quality: Standard table method; checked against known values in
 *   the tests.
 */
export function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of data) crc = (CRC_TABLE[(crc ^ byte) & 0xff] as number) ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * What: Runs bytes through a compression stream ("gzip" or "deflate-raw").
 * Why: CompressionStream is the web standard available in Node and Chrome.
 * Security/quality: Only compresses data made by this tool.
 */
export async function compress(data: Uint8Array, format: 'gzip' | 'deflate-raw'): Promise<Uint8Array> {
  const stream = new Blob([new Uint8Array(data)]).stream().pipeThrough(new CompressionStream(format));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/**
 * What: Joins byte arrays.
 * Why: Archives are built from many small parts.
 * Security/quality: Pure helper.
 */
export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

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
 * Why: Used for WACZ packages and capture ZIPs.
 * Security/quality: File names are stored as UTF-8 (flag bit 11). Throws if
 *   the archive would exceed classic ZIP limits.
 */
export async function buildZip(entries: readonly ZipEntry[], date: Date): Promise<Uint8Array> {
  const { time, day } = dosTime(date);
  const enc = new TextEncoder();
  const locals: Uint8Array[] = [];
  const centrals: Uint8Array[] = [];
  let offset = 0;
  for (const entry of entries) {
    if (!safeEntryName(entry.name, true)) throw new TypeError(`Bad ZIP entry name ${entry.name}`);
    const name = enc.encode(entry.name);
    const data = entry.deflate ? await compress(entry.data, 'deflate-raw') : entry.data;
    const crc = crc32(entry.data);
    if (entry.data.length > LIMIT || data.length > LIMIT || offset > LIMIT) throw new RangeError('Archive too large for ZIP');
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true);
    local.setUint16(6, 0x0800, true);
    local.setUint16(8, entry.deflate ? 8 : 0, true);
    local.setUint16(10, time, true);
    local.setUint16(12, day, true);
    local.setUint32(14, crc, true);
    local.setUint32(18, data.length, true);
    local.setUint32(22, entry.data.length, true);
    local.setUint16(26, name.length, true);
    const central = new DataView(new ArrayBuffer(46));
    central.setUint32(0, 0x02014b50, true);
    central.setUint16(4, 20, true);
    central.setUint16(6, 20, true);
    central.setUint16(8, 0x0800, true);
    central.setUint16(10, entry.deflate ? 8 : 0, true);
    central.setUint16(12, time, true);
    central.setUint16(14, day, true);
    central.setUint32(16, crc, true);
    central.setUint32(20, data.length, true);
    central.setUint32(24, entry.data.length, true);
    central.setUint16(28, name.length, true);
    central.setUint32(42, offset, true);
    locals.push(new Uint8Array(local.buffer), name, data);
    centrals.push(new Uint8Array(central.buffer), name);
    offset += 30 + name.length + data.length;
  }
  const centralSize = centrals.reduce((sum, b) => sum + b.length, 0);
  if (offset + centralSize > LIMIT) throw new RangeError('Archive too large for ZIP');
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, entries.length, true);
  end.setUint16(10, entries.length, true);
  end.setUint32(12, centralSize, true);
  end.setUint32(16, offset, true);
  return concatBytes([...locals, ...centrals, new Uint8Array(end.buffer)]);
}
