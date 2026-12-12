/**
 * What: Builds a small sRGB colour profile (ICC version 2, display class)
 *   from the published sRGB values.
 * Why: PDF/A requires an "output intent" with an embedded ICC profile when a
 *   file uses device RGB colours, as browser PDFs do. Building the profile
 *   here means no third-party profile file, no licence question and no
 *   download; the numbers are those of the sRGB standard (IEC 61966-2-1),
 *   adapted to the D50 white point that ICC profiles use.
 * Security/quality: Pure function with fixed inputs; the result is the same
 *   on every call and is checked by tests (header fields, tag table, sizes).
 */

/** sRGB red, green and blue primaries in PCS XYZ (D50), as used by common sRGB profiles. */
const PRIMARIES = {
  rXYZ: [0.436065674, 0.222488403, 0.013916016],
  gXYZ: [0.385147095, 0.716873169, 0.097076416],
  bXYZ: [0.143066406, 0.06060791, 0.714096069],
} as const;
/** D50 white point of the profile connection space. */
const D50 = [0.9642, 1.0, 0.8249] as const;
/** Entries of the tone curve table. */
const CURVE_POINTS = 1024;
/** Description stored in the profile. */
export const SRGB_DESCRIPTION = 'sRGB IEC61966-2.1';

/**
 * What: Writes big-endian values into a growing byte list.
 * Why: ICC profiles store every number big-endian.
 * Security/quality: Masks every byte to 0..255, so no value can spill over.
 */
class Writer {
  readonly bytes: number[] = [];
  u8(v: number): void {
    this.bytes.push(v & 0xff);
  }
  u16(v: number): void {
    this.u8(v >>> 8);
    this.u8(v);
  }
  u32(v: number): void {
    this.u16(v >>> 16);
    this.u16(v & 0xffff);
  }
  sig(s: string): void {
    for (let i = 0; i < 4; i += 1) this.u8(s.charCodeAt(i));
  }
  s15f16(v: number): void {
    this.u32(Math.round(v * 65536) >>> 0);
  }
  zeros(n: number): void {
    for (let i = 0; i < n; i += 1) this.u8(0);
  }
  ascii(s: string): void {
    for (let i = 0; i < s.length; i += 1) this.u8(s.charCodeAt(i) & 0x7f);
  }
  pad4(): void {
    while (this.bytes.length % 4 !== 0) this.u8(0);
  }
}

/**
 * What: Encodes an XYZ tag (one colour value in the connection space).
 * Why: Used for the white point and the three primaries.
 * Security/quality: Fixed layout: type, reserved, three s15Fixed16 values.
 */
function xyzTag(x: number, y: number, z: number): number[] {
  const w = new Writer();
  w.sig('XYZ ');
  w.zeros(4);
  w.s15f16(x);
  w.s15f16(y);
  w.s15f16(z);
  return w.bytes;
}

/**
 * What: Encodes the sRGB tone curve as a 1024-point table.
 * Why: ICC version 2 has no parametric curves; a table reproduces the sRGB
 *   curve (linear part near black, power 2.4 above) closely.
 * Security/quality: Values are clamped by construction to 0..65535.
 */
function curveTag(): number[] {
  const w = new Writer();
  w.sig('curv');
  w.zeros(4);
  w.u32(CURVE_POINTS);
  for (let i = 0; i < CURVE_POINTS; i += 1) {
    const x = i / (CURVE_POINTS - 1);
    const linear = x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
    w.u16(Math.round(linear * 65535));
  }
  return w.bytes;
}

/**
 * What: Encodes the profile description (version 2 text description type).
 * Why: Validators and viewers show this name; PDF/A checkers read it.
 * Security/quality: ASCII only; empty Unicode and ScriptCode parts.
 */
function descTag(text: string): number[] {
  const w = new Writer();
  w.sig('desc');
  w.zeros(4);
  w.u32(text.length + 1);
  w.ascii(text);
  w.u8(0);
  w.u32(0); // Unicode language code
  w.u32(0); // Unicode count
  w.u16(0); // ScriptCode code
  w.u8(0); // ScriptCode count
  w.zeros(67);
  return w.bytes;
}

/**
 * What: Encodes a plain ASCII text tag.
 * Why: Used for the copyright tag that the format requires.
 * Security/quality: ASCII only, NUL-terminated.
 */
function textTag(text: string): number[] {
  const w = new Writer();
  w.sig('text');
  w.zeros(4);
  w.ascii(text);
  w.u8(0);
  return w.bytes;
}

/**
 * What: Returns the bytes of the sRGB profile.
 * Why: Embedded in every PDF/A file as the output intent.
 * Security/quality: Header, tag table and data follow ICC.1:2001-04
 *   (version 2.1); tag data blocks start on 4-byte boundaries.
 */
export function buildSrgbIcc(): Uint8Array {
  const curve = curveTag();
  const tags: Array<[string, number[]]> = [
    ['desc', descTag(SRGB_DESCRIPTION)],
    ['cprt', textTag('No copyright, use freely')],
    ['wtpt', xyzTag(D50[0], D50[1], D50[2])],
    ['rXYZ', xyzTag(...PRIMARIES.rXYZ)],
    ['gXYZ', xyzTag(...PRIMARIES.gXYZ)],
    ['bXYZ', xyzTag(...PRIMARIES.bXYZ)],
  ];
  // Data layout: header (128) + tag count (4) + 9 entries * 12, then blocks.
  const tableSize = 4 + (tags.length + 3) * 12;
  let offset = 128 + tableSize;
  const placed: Array<{ sig: string; offset: number; size: number; data: number[] }> = [];
  for (const [sig, data] of tags) {
    placed.push({ sig, offset, size: data.length, data });
    offset += data.length + ((4 - (data.length % 4)) % 4);
  }
  const curveOffset = offset;
  const total = curveOffset + curve.length;

  const w = new Writer();
  w.u32(total);
  w.zeros(4); // preferred CMM
  w.u32(0x02100000); // version 2.1
  w.sig('mntr');
  w.sig('RGB ');
  w.sig('XYZ ');
  for (const part of [2026, 12, 12, 0, 0, 0]) w.u16(part);
  w.sig('acsp');
  w.zeros(4); // platform
  w.zeros(4); // flags
  w.zeros(4); // manufacturer
  w.zeros(4); // model
  w.zeros(8); // attributes
  w.u32(0); // rendering intent: perceptual
  w.s15f16(D50[0]);
  w.s15f16(D50[1]);
  w.s15f16(D50[2]);
  w.zeros(4); // creator
  w.zeros(16); // profile ID (unused in version 2)
  w.zeros(28); // reserved
  w.u32(tags.length + 3);
  for (const tag of placed) {
    w.sig(tag.sig);
    w.u32(tag.offset);
    w.u32(tag.size);
  }
  for (const sig of ['rTRC', 'gTRC', 'bTRC']) {
    w.sig(sig);
    w.u32(curveOffset);
    w.u32(curve.length);
  }
  for (const tag of placed) {
    for (const b of tag.data) w.u8(b);
    w.pad4();
  }
  for (const b of curve) w.u8(b);
  if (w.bytes.length !== total) throw new Error('ICC size mismatch');
  return Uint8Array.from(w.bytes);
}
