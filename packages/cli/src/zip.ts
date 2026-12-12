/**
 * What: Reads ZIP archives (capture ZIPs, WACZ) for checking; writing is
 *   in the shared core and re-exported here.
 * Why: Reading uses Node's zlib (inflate, CRC-32) and is only needed by the
 *   command line ("validate", index rebuild).
 * Security/quality: See openZip; entry names use the same strict check as
 *   the writer.
 */
import { crc32, inflateRawSync } from 'node:zlib';

export { buildZip, safeEntryName, type ZipEntry } from '@print-to-pdf/core';
import { safeEntryName } from '@print-to-pdf/core';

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
