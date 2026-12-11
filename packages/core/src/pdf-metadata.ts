/**
 * What: Writes the document information (Title, Subject, Keywords, Creator,
 *   CreationDate, ModDate) into a PDF by appending an incremental update.
 * Why: The browser's print function cannot set these fields. With them, the
 *   source URL and capture time travel inside the PDF even if the JSON sidecar
 *   is lost. An incremental update leaves every byte the browser produced
 *   untouched and only appends a new information object, a small
 *   cross-reference section and a new trailer, as the PDF standard allows.
 * Security/quality: No third-party library is needed. The original browser
 *   output stays a byte-identical prefix of the result, which makes the
 *   capture easy to verify. All text values are written as UTF-16 hex strings,
 *   so page titles can never break out of a string and inject PDF syntax.
 *   Input that does not have the simple structure the browser produces is
 *   rejected with an error instead of being guessed at.
 */

import type { PdfDocumentInfo } from './evidence.ts';

/** How many bytes from the end are searched for "startxref". */
const TAIL_BYTES = 2048;

/** Decoder that maps every byte to exactly one character, so offsets match. */
const latin1 = new TextDecoder('latin1');
const ascii = new TextEncoder();

/** Error for PDFs whose structure this writer does not support. */
export class UnsupportedPdfError extends Error {
  override readonly name = 'UnsupportedPdfError';
}

/**
 * What: Encodes text as a PDF hex string in UTF-16BE with byte order mark.
 * Why: This form holds any Unicode text (umlauts, other scripts) and needs no
 *   escaping rules.
 * Security/quality: Hex digits only, so characters such as ")" or ">>" in a
 *   page title cannot end the string early.
 */
export function pdfTextString(value: string): string {
  let hex = 'FEFF';
  for (let i = 0; i < value.length; i += 1) hex += value.charCodeAt(i).toString(16).padStart(4, '0').toUpperCase();
  return `<${hex}>`;
}

/**
 * What: Finds where the last cross-reference section starts.
 * Why: The new section must point back to it with /Prev.
 * Security/quality: Only the final bytes are searched, and the value must lie
 *   inside the file.
 */
function lastXrefOffset(text: string): number {
  const tail = text.slice(-TAIL_BYTES);
  const match = /startxref\s+(\d+)\s+%%EOF\s*$/u.exec(tail);
  const offset = match === null ? Number.NaN : Number(match[1]);
  if (!Number.isSafeInteger(offset) || offset <= 0 || offset >= text.length) {
    throw new UnsupportedPdfError('No valid startxref at the end of the PDF');
  }
  return offset;
}

/** Values read from the classic trailer. */
interface Trailer {
  readonly size: number;
  readonly root: string;
  readonly info?: { readonly num: number; readonly gen: number };
  readonly id?: string;
}

/**
 * What: Reads Size, Root, Info and ID from the trailer after a classic
 *   cross-reference table.
 * Why: The new trailer repeats Root and ID and must know the object count.
 * Security/quality: Requires the classic "xref ... trailer" form that the
 *   browser writes; cross-reference streams are reported as unsupported.
 */
function readTrailer(text: string, xrefOffset: number): Trailer {
  if (!text.startsWith('xref', xrefOffset)) {
    throw new UnsupportedPdfError('Only classic cross-reference tables are supported');
  }
  const match = /trailer\s*<<([\s\S]*?)>>\s*startxref/u.exec(text.slice(xrefOffset));
  const dict = match?.[1];
  if (dict === undefined) throw new UnsupportedPdfError('No trailer found');
  const size = Number(/\/Size\s+(\d+)/u.exec(dict)?.[1]);
  const root = /\/Root\s+(\d+\s+\d+\s+R)/u.exec(dict)?.[1];
  if (!Number.isSafeInteger(size) || size <= 0 || root === undefined) {
    throw new UnsupportedPdfError('Trailer without Size or Root');
  }
  const info = /\/Info\s+(\d+)\s+(\d+)\s+R/u.exec(dict);
  const id = /\/ID\s*\[[^\]]*\]/u.exec(dict)?.[0];
  return {
    size,
    root,
    ...(info === null ? {} : { info: { num: Number(info[1]), gen: Number(info[2]) } }),
    ...(id === undefined ? {} : { id }),
  };
}

/**
 * What: Looks up the byte offset of an object in a classic cross-reference
 *   table.
 * Why: Needed to read the browser's existing Producer entry, so it is kept.
 * Security/quality: Parses only the documented fixed-width entry format;
 *   returns undefined when the object is not found.
 */
function objectOffset(text: string, xrefOffset: number, num: number): number | undefined {
  const end = text.indexOf('trailer', xrefOffset);
  const lines = text.slice(xrefOffset + 4, end).split(/\r\n|\r|\n/u).map((l) => l.trim()).filter((l) => l !== '');
  for (let i = 0; i < lines.length; ) {
    const header = /^(\d+)\s+(\d+)$/u.exec(lines[i] ?? '');
    if (header === null) return undefined;
    const first = Number(header[1]);
    const count = Number(header[2]);
    if (num >= first && num < first + count) {
      const entry = /^(\d{10})\s+\d{5}\s+n$/u.exec(lines[i + 1 + (num - first)] ?? '');
      return entry === null ? undefined : Number(entry[1]);
    }
    i += 1 + count;
  }
  return undefined;
}

/**
 * What: Returns the Producer entry of the existing information object, as
 *   written (for example "(Skia/PDF m158)"), if there is one.
 * Why: The browser's Producer names the engine that rendered the PDF; it is
 *   useful evidence and should survive.
 * Security/quality: Best effort; the token is copied only if it is a simple
 *   literal or hex string, otherwise it is left out.
 */
function existingProducer(text: string, xrefOffset: number, info: Trailer['info']): string | undefined {
  if (info === undefined) return undefined;
  const at = objectOffset(text, xrefOffset, info.num);
  if (at === undefined) return undefined;
  const object = text.slice(at, text.indexOf('endobj', at));
  return /\/Producer\s*(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>)/u.exec(object)?.[1];
}

/**
 * What: Returns a new PDF: the original bytes followed by an incremental
 *   update with the given document information.
 * Why: Keeps all metadata writing in one place for every front end.
 * Security/quality: The input is never modified. The date strings are
 *   checked against the PDF date format before they are written, and every
 *   other value is hex-encoded.
 */
export function applyPdfMetadata(pdf: Uint8Array, info: PdfDocumentInfo): Uint8Array {
  if (!/^D:\d{14}(?:Z|[+-]\d{2}'\d{2}')$/u.test(info.creationDatePdf)) {
    throw new TypeError('Invalid PDF date');
  }
  const text = latin1.decode(pdf);
  if (!text.startsWith('%PDF-')) throw new UnsupportedPdfError('Not a PDF');
  const prev = lastXrefOffset(text);
  const trailer = readTrailer(text, prev);
  const producer = existingProducer(text, prev, trailer.info);

  const num = trailer.info?.num ?? trailer.size;
  const gen = trailer.info?.gen ?? 0;
  const size = Math.max(trailer.size, num + 1);
  const entries = [
    ...(info.title === '' ? [] : [`/Title ${pdfTextString(info.title)}`]),
    `/Subject ${pdfTextString(info.subject)}`,
    `/Keywords ${pdfTextString(info.keywords.join(', '))}`,
    `/Creator ${pdfTextString(info.creator)}`,
    ...(producer === undefined ? [] : [`/Producer ${producer}`]),
    `/CreationDate (${info.creationDatePdf})`,
    `/ModDate (${info.creationDatePdf})`,
  ];

  const objectStart = pdf.length + 1;
  const object = `\n${num} ${gen} obj\n<<${entries.join('\n')}>>\nendobj\n`;
  const xrefStart = pdf.length + object.length;
  const xref =
    `xref\n${num} 1\n${String(objectStart).padStart(10, '0')} ${String(gen).padStart(5, '0')} n \n` +
    `trailer\n<</Size ${size} /Root ${trailer.root} /Info ${num} ${gen} R /Prev ${prev}` +
    `${trailer.id === undefined ? '' : ` ${trailer.id}`}>>\nstartxref\n${xrefStart}\n%%EOF\n`;

  const appended = ascii.encode(object + xref);
  const out = new Uint8Array(pdf.length + appended.length);
  out.set(pdf, 0);
  out.set(appended, pdf.length);
  return out;
}
