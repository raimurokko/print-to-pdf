/**
 * What: Writes the document information (Title, Subject, Keywords, Creator,
 *   CreationDate, ModDate) into a PDF by appending an incremental update, and
 *   optionally turns the PDF into PDF/A-2 or PDF/A-3 in the same update
 *   (XMP metadata, sRGB output intent, file identifier, embedded files).
 * Why: The browser's print function cannot set these fields. With them, the
 *   source URL and capture time travel inside the PDF even if the JSON sidecar
 *   is lost. An incremental update leaves every byte the browser produced
 *   untouched and only appends a new information object, a small
 *   cross-reference section and a new trailer, as the PDF standard allows.
 *   PDF/A is the ISO standard for long-term archiving; the browser's output
 *   already meets most of it (embedded fonts, tags, no scripts), so only the
 *   missing catalogue entries have to be added.
 * Security/quality: No third-party library is needed. The original browser
 *   output stays a byte-identical prefix of the result, which makes the
 *   capture easy to verify. All text values are written as UTF-16 hex strings,
 *   so page titles can never break out of a string and inject PDF syntax.
 *   Input that does not have the simple structure the browser produces is
 *   rejected with an error instead of being guessed at.
 */

import type { PdfDocumentInfo } from './evidence.ts';
import { buildSrgbIcc, SRGB_DESCRIPTION } from './icc.ts';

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
 * What: Finds an object's offset, newest cross-reference section first,
 *   then older ones through /Prev.
 * Why: A PDF that already had an update (for example our own metadata)
 *   keeps unchanged objects only in older sections.
 * Security/quality: Follows at most 32 sections and never the same one
 *   twice, so a loop in /Prev cannot hang the program.
 */
function findObject(text: string, xrefOffset: number, num: number): number | undefined {
  const seen = new Set<number>();
  let at: number | undefined = xrefOffset;
  while (at !== undefined && !seen.has(at) && seen.size < 32) {
    seen.add(at);
    const found = objectOffset(text, at, num);
    if (found !== undefined) return found;
    const dict: string = /trailer\s*<<([\s\S]*?)>>\s*startxref/u.exec(text.slice(at))?.[1] ?? '';
    const prev: number = Number(/\/Prev\s+(\d+)/u.exec(dict)?.[1]);
    at = Number.isSafeInteger(prev) && prev > 0 && prev < text.length && text.startsWith('xref', prev) ? prev : undefined;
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
  const at = findObject(text, xrefOffset, info.num);
  if (at === undefined) return undefined;
  const object = text.slice(at, text.indexOf('endobj', at));
  return /\/Producer\s*(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>)/u.exec(object)?.[1];
}

/** One object to append, as complete bytes from "N G obj" to "endobj". */
interface NewObject {
  readonly num: number;
  readonly gen: number;
  readonly bytes: Uint8Array;
}

/**
 * What: Joins byte arrays.
 * Why: Objects are built from text and binary parts (streams).
 * Security/quality: Allocates exactly the needed size.
 */
function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/**
 * What: Builds an object from a dictionary and optional stream data.
 * Why: All new objects share the same framing.
 * Security/quality: The stream length is written from the real byte count;
 *   the layout ("N G obj" + EOL, EOL + "endobj") follows the PDF/A rules
 *   for object framing.
 */
function makeObject(num: number, gen: number, dict: string, stream?: Uint8Array): NewObject {
  if (stream === undefined) return { num, gen, bytes: utf8.encode(`${num} ${gen} obj\n${dict}\nendobj\n`) };
  const head = dict.replace(/>>\s*$/u, `/Length ${stream.length}>>`);
  return {
    num,
    gen,
    bytes: concat([utf8.encode(`${num} ${gen} obj\n${head}\nstream\n`), stream, utf8.encode('\nendstream\nendobj\n')]),
  };
}

/**
 * What: Appends objects, a cross-reference section and a trailer to a PDF.
 * Why: Shared by plain metadata writing and PDF/A conversion.
 * Security/quality: Offsets are counted in bytes, so UTF-8 text in the XMP
 *   stream cannot shift them. Entries are grouped into subsections of
 *   consecutive numbers, as the format requires.
 */
function appendUpdate(pdf: Uint8Array, objects: readonly NewObject[], trailer: string): Uint8Array {
  const parts: Uint8Array[] = [pdf, utf8.encode('\n')];
  let at = pdf.length + 1;
  const offsets = new Map<number, { at: number; gen: number }>();
  for (const object of objects) {
    offsets.set(object.num, { at, gen: object.gen });
    parts.push(object.bytes);
    at += object.bytes.length;
  }
  const nums = [...offsets.keys()].sort((a, b) => a - b);
  let xref = 'xref\n';
  for (let i = 0; i < nums.length; ) {
    let j = i;
    while (j + 1 < nums.length && nums[j + 1] === (nums[j] ?? 0) + 1) j += 1;
    xref += `${nums[i]} ${j - i + 1}\n`;
    for (let k = i; k <= j; k += 1) {
      const entry = offsets.get(nums[k] ?? -1);
      if (entry === undefined) throw new Error('internal: missing offset');
      xref += `${String(entry.at).padStart(10, '0')} ${String(entry.gen).padStart(5, '0')} n \n`;
    }
    i = j + 1;
  }
  parts.push(utf8.encode(`${xref}trailer\n<<${trailer}>>\nstartxref\n${at}\n%%EOF\n`));
  return concat(parts);
}

/** UTF-8 encoder for new objects (XMP is UTF-8; everything else is ASCII). */
const utf8 = new TextEncoder();

/**
 * What: Builds the Info dictionary entries.
 * Why: Shared by plain metadata writing and PDF/A conversion.
 * Security/quality: Every text value is hex-encoded.
 */
function infoEntries(info: PdfDocumentInfo, producer: string | undefined): string[] {
  return [
    ...(info.title === '' ? [] : [`/Title ${pdfTextString(info.title)}`]),
    `/Subject ${pdfTextString(info.subject)}`,
    `/Keywords ${pdfTextString(info.keywords.join(', '))}`,
    `/Creator ${pdfTextString(info.creator)}`,
    ...(producer === undefined ? [] : [`/Producer ${producer}`]),
    `/CreationDate (${info.creationDatePdf})`,
    `/ModDate (${info.creationDatePdf})`,
  ];
}

/** Everything read once from the original PDF. */
interface Source {
  readonly text: string;
  readonly prev: number;
  readonly trailer: Trailer;
  readonly producer: string | undefined;
}

/**
 * What: Checks the date format and reads trailer and Producer.
 * Why: Common first step of both public functions.
 * Security/quality: Rejects anything that is not the simple structure
 *   browsers write.
 */
function readSource(pdf: Uint8Array, info: PdfDocumentInfo): Source {
  if (!/^D:\d{14}(?:Z|[+-]\d{2}'\d{2}')$/u.test(info.creationDatePdf)) {
    throw new TypeError('Invalid PDF date');
  }
  const text = latin1.decode(pdf);
  if (!text.startsWith('%PDF-')) throw new UnsupportedPdfError('Not a PDF');
  const prev = lastXrefOffset(text);
  const trailer = readTrailer(text, prev);
  return { text, prev, trailer, producer: existingProducer(text, prev, trailer.info) };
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
  const src = readSource(pdf, info);
  const num = src.trailer.info?.num ?? src.trailer.size;
  const gen = src.trailer.info?.gen ?? 0;
  const size = Math.max(src.trailer.size, num + 1);
  const object = makeObject(num, gen, `<<${infoEntries(info, src.producer).join('\n')}>>`);
  return appendUpdate(
    pdf,
    [object],
    `/Size ${size} /Root ${src.trailer.root} /Info ${num} ${gen} R /Prev ${src.prev}${src.trailer.id === undefined ? '' : ` ${src.trailer.id}`}`,
  );
}

/** PDF/A part and conformance level. */
export type PdfAPart = 2 | 3;
export type PdfALevel = 'A' | 'U' | 'B';

/** A file embedded in a PDF/A-3 document. */
export interface PdfAttachment {
  readonly name: string;
  readonly mediaType: string;
  readonly data: Uint8Array;
  readonly description: string;
  /** How the file relates to the document (PDF/A-3 /AFRelationship). */
  readonly relationship: 'Data' | 'Source' | 'Supplement' | 'Alternative';
}

/** Options for toPdfA. */
export interface PdfAOptions {
  readonly part: PdfAPart;
  readonly level: PdfALevel;
  /** Only for part 3. */
  readonly attachments?: readonly PdfAttachment[];
}

/**
 * What: Escapes text for XML content.
 * Why: Titles and addresses go into the XMP metadata.
 * Security/quality: Escapes the five XML special characters, so page text
 *   can never add XML elements; control characters were already removed
 *   from these values by cleanText.
 */
function xml(value: string): string {
  return value.replace(/&/gu, '&amp;').replace(/</gu, '&lt;').replace(/>/gu, '&gt;').replace(/"/gu, '&quot;').replace(/'/gu, '&apos;');
}

/**
 * What: Turns a PDF date (D:YYYYMMDDHHmmSS+HH'mm') into ISO 8601.
 * Why: XMP dates must state the same moment as the Info dictionary.
 * Security/quality: The input format was checked before.
 */
function pdfDateToIso(date: string): string {
  const m = /^D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(Z|([+-]\d{2})'(\d{2})')$/u.exec(date);
  if (m === null) throw new TypeError('Invalid PDF date');
  const zone = m[7] === 'Z' ? 'Z' : `${m[8]}:${m[9]}`;
  return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}${zone}`;
}

/**
 * What: Decodes a PDF string token, literal "(…)" or hex "<…>".
 * Why: The XMP copy of Producer must hold the same text as the Info entry.
 * Security/quality: Handles the escapes browsers use; UTF-16 hex with byte
 *   order mark is decoded, other bytes are read as Latin-1.
 */
function decodePdfString(token: string): string {
  if (token.startsWith('<')) {
    const hex = token.slice(1, -1).replace(/\s+/gu, '');
    const bytes = Uint8Array.from(hex.match(/../gu) ?? [], (h) => Number.parseInt(h, 16));
    if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be').decode(bytes.subarray(2));
    return latin1.decode(bytes);
  }
  return token
    .slice(1, -1)
    .replace(/\\([nrtbf()\\]|[0-7]{1,3})/gu, (_, c: string) => {
      const map: Record<string, string> = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', '(': '(', ')': ')', '\\': '\\' };
      return map[c] ?? String.fromCharCode(Number.parseInt(c, 8));
    });
}

/**
 * What: Builds the XMP metadata packet.
 * Why: PDF/A identifies itself through pdfaid:part and pdfaid:conformance in
 *   XMP, and XMP must repeat the Info values.
 * Security/quality: All values are XML-escaped.
 */
function xmpPacket(info: PdfDocumentInfo, producer: string | undefined, part: PdfAPart, level: PdfALevel): string {
  const date = pdfDateToIso(info.creationDatePdf);
  const lines = [
    '<?xpacket begin="\uFEFF" id="W5M0MpCehiHzreSzNTczkc9d"?>',
    '<x:xmpmeta xmlns:x="adobe:ns:meta/">',
    '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
    '<rdf:Description rdf:about=""',
    ' xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/"',
    ' xmlns:dc="http://purl.org/dc/elements/1.1/"',
    ' xmlns:xmp="http://ns.adobe.com/xap/1.0/"',
    ' xmlns:pdf="http://ns.adobe.com/pdf/1.3/">',
    `<pdfaid:part>${part}</pdfaid:part>`,
    `<pdfaid:conformance>${level}</pdfaid:conformance>`,
    ...(info.title === '' ? [] : [`<dc:title><rdf:Alt><rdf:li xml:lang="x-default">${xml(info.title)}</rdf:li></rdf:Alt></dc:title>`]),
    `<dc:description><rdf:Alt><rdf:li xml:lang="x-default">${xml(info.subject)}</rdf:li></rdf:Alt></dc:description>`,
    `<pdf:Keywords>${xml(info.keywords.join(', '))}</pdf:Keywords>`,
    ...(producer === undefined ? [] : [`<pdf:Producer>${xml(decodePdfString(producer))}</pdf:Producer>`]),
    `<xmp:CreatorTool>${xml(info.creator)}</xmp:CreatorTool>`,
    `<xmp:CreateDate>${date}</xmp:CreateDate>`,
    `<xmp:ModifyDate>${date}</xmp:ModifyDate>`,
    '</rdf:Description>',
    '</rdf:RDF>',
    '</x:xmpmeta>',
    '<?xpacket end="w"?>',
  ];
  return lines.join('\n');
}

/**
 * What: Reads the inner text of the catalogue dictionary.
 * Why: The new catalogue keeps every existing entry (pages, tags, outline,
 *   language) and adds the PDF/A entries.
 * Security/quality: Refuses catalogues that already carry entries this
 *   function would add, so nothing is silently duplicated.
 */
function catalogBody(src: Source): { num: number; gen: number; body: string } {
  const m = /^(\d+)\s+(\d+)\s+R$/u.exec(src.trailer.root);
  if (m === null) throw new UnsupportedPdfError('Bad Root reference');
  const num = Number(m[1]);
  const gen = Number(m[2]);
  const at = findObject(src.text, src.prev, num);
  if (at === undefined) throw new UnsupportedPdfError('Catalog not found');
  const object = src.text.slice(at, src.text.indexOf('endobj', at));
  const open = object.indexOf('<<');
  const close = object.lastIndexOf('>>');
  if (open < 0 || close <= open) throw new UnsupportedPdfError('Catalog is not a dictionary');
  const body = object.slice(open + 2, close);
  if (/\/(Metadata|OutputIntents|AF|Names)\b/u.test(body)) {
    throw new UnsupportedPdfError('Catalog already has PDF/A or name-tree entries');
  }
  return { num, gen, body };
}

/**
 * What: Makes a file identifier from the original bytes.
 * Why: PDF/A requires /ID in the trailer; browser PDFs have none.
 * Security/quality: Derived from the content (first 16 bytes of its
 *   SHA-256), so the same input always gives the same identifier.
 */
async function fileId(pdf: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', new Uint8Array(pdf)));
  const hex = [...digest.subarray(0, 16)].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `/ID [<${hex}> <${hex}>]`;
}

/**
 * What: Returns a PDF/A version of a browser PDF in one incremental update:
 *   Info, XMP metadata, sRGB output intent, new catalogue, file identifier,
 *   and for part 3 the embedded files.
 * Why: Archive-grade evidence. Part 2 is the required file; part 3 is an
 *   extra copy that carries the JSON record and the article text inside.
 * Security/quality: The original bytes stay an unchanged prefix. Embedded
 *   files are refused for part 2, where the standard does not allow them.
 *   Whether the result really conforms is decided by a validator, not here.
 */
export async function toPdfA(pdf: Uint8Array, info: PdfDocumentInfo, options: PdfAOptions): Promise<Uint8Array> {
  const attachments = options.attachments ?? [];
  if (options.part === 2 && attachments.length > 0) throw new TypeError('PDF/A-2 cannot embed files');
  const src = readSource(pdf, info);
  const catalog = catalogBody(src);
  const infoNum = src.trailer.info?.num ?? src.trailer.size;
  const infoGen = src.trailer.info?.gen ?? 0;
  let next = Math.max(src.trailer.size, infoNum + 1);
  const take = () => next++;

  const objects: NewObject[] = [makeObject(infoNum, infoGen, `<<${infoEntries(info, src.producer).join('\n')}>>`)];
  const xmpNum = take();
  objects.push(makeObject(xmpNum, 0, '<</Type /Metadata /Subtype /XML>>', utf8.encode(xmpPacket(info, src.producer, options.part, options.level))));
  const iccNum = take();
  objects.push(makeObject(iccNum, 0, '<</N 3>>', buildSrgbIcc()));
  const intentNum = take();
  objects.push(
    makeObject(
      intentNum,
      0,
      `<</Type /OutputIntent /S /GTS_PDFA1 /OutputConditionIdentifier (${SRGB_DESCRIPTION}) /Info (${SRGB_DESCRIPTION}) /DestOutputProfile ${iccNum} 0 R>>`,
    ),
  );

  const specs: Array<{ key: string; num: number }> = [];
  for (const file of attachments) {
    if (/[/\\]/u.test(file.name) || file.name === '') throw new TypeError('Attachment needs a plain file name');
    const date = info.creationDatePdf;
    const subtype = `/${file.mediaType.replace(/[^A-Za-z0-9.+-]/gu, (c) => `#${c.charCodeAt(0).toString(16).padStart(2, '0')}`)}`;
    const streamNum = take();
    objects.push(
      makeObject(streamNum, 0, `<</Type /EmbeddedFile /Subtype ${subtype} /Params <</Size ${file.data.length} /ModDate (${date})>>>>`, file.data),
    );
    const specNum = take();
    const ascii = file.name.replace(/[^\x20-\x7e]/gu, '_').replace(/[()\\]/gu, '_');
    objects.push(
      makeObject(
        specNum,
        0,
        `<</Type /Filespec /F (${ascii}) /UF ${pdfTextString(file.name)} /EF <</F ${streamNum} 0 R /UF ${streamNum} 0 R>> ` +
          `/Desc ${pdfTextString(file.description)} /AFRelationship /${file.relationship}>>`,
      ),
    );
    specs.push({ key: pdfTextString(file.name), num: specNum });
  }
  specs.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));

  const extra = [
    `/Metadata ${xmpNum} 0 R`,
    `/OutputIntents [${intentNum} 0 R]`,
    ...(specs.length === 0
      ? []
      : [
          `/AF [${specs.map((s) => `${s.num} 0 R`).join(' ')}]`,
          `/Names <</EmbeddedFiles <</Names [${specs.map((s) => `${s.key} ${s.num} 0 R`).join(' ')}]>>>>`,
        ]),
  ];
  objects.push(makeObject(catalog.num, catalog.gen, `<<${catalog.body}\n${extra.join('\n')}>>`));

  const id = src.trailer.id ?? (await fileId(pdf));
  return appendUpdate(pdf, objects, `/Size ${next} /Root ${catalog.num} ${catalog.gen} R /Info ${infoNum} ${infoGen} R /Prev ${src.prev} ${id}`);
}
