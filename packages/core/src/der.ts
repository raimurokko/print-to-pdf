/**
 * What: A small reader and writer for ASN.1 DER, the binary format of
 *   time-stamp requests, responses and certificates.
 * Why: RFC 3161 time-stamps are DER. Only a handful of structures are needed,
 *   so a short, dependency-free reader is easier to review than a full ASN.1
 *   library, and it runs both in Node and in the browser extension.
 * Security/quality: The input comes from a remote server and is untrusted.
 *   Every length is checked against the buffer before use, indefinite and
 *   over-long lengths are refused, and nesting depth is limited by the
 *   callers, which only walk known structures. Errors throw instead of
 *   returning partial data.
 */

/** One DER element: its tag, where it lies, and its contents. */
export interface DerNode {
  readonly tag: number;
  /** The whole element (tag, length and contents). */
  readonly raw: Uint8Array;
  /** The contents only. */
  readonly value: Uint8Array;
}

/** Common universal tags. */
export const TAG = {
  boolean: 0x01,
  integer: 0x02,
  bitString: 0x03,
  octetString: 0x04,
  null: 0x05,
  oid: 0x06,
  utf8String: 0x0c,
  sequence: 0x30,
  set: 0x31,
  generalizedTime: 0x18,
} as const;

/**
 * What: Reads one DER element starting at an offset.
 * Why: Base step for walking any structure.
 * Security/quality: Refuses multi-byte tags, indefinite lengths, lengths over
 *   four bytes and elements that run past the end of the buffer.
 */
export function readDer(bytes: Uint8Array, offset = 0): DerNode {
  if (offset + 2 > bytes.length) throw new RangeError('DER: truncated');
  const tag = bytes[offset] as number;
  if ((tag & 0x1f) === 0x1f) throw new RangeError('DER: long tags are not supported');
  let length = bytes[offset + 1] as number;
  let header = 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) throw new RangeError('DER: bad length');
    if (offset + 2 + count > bytes.length) throw new RangeError('DER: truncated');
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + (bytes[offset + 2 + i] as number);
    header += count;
  }
  const end = offset + header + length;
  if (end > bytes.length) throw new RangeError('DER: element runs past the end');
  return {
    tag,
    raw: bytes.subarray(offset, end),
    value: bytes.subarray(offset + header, end),
  };
}

/**
 * What: Reads a whole buffer as exactly one DER element.
 * Why: Trailing bytes after a response would be ignored by a lax reader and
 *   could hide data that was never checked.
 * Security/quality: Throws on trailing bytes.
 */
export function readDerExact(bytes: Uint8Array): DerNode {
  const node = readDer(bytes, 0);
  if (node.raw.length !== bytes.length) throw new RangeError('DER: trailing bytes');
  return node;
}

/**
 * What: Lists the elements inside a constructed element (SEQUENCE, SET, [n]).
 * Why: Structures are walked by position.
 * Security/quality: Refuses primitive elements, so a wrong tag is caught.
 */
export function derChildren(node: DerNode): DerNode[] {
  if ((node.tag & 0x20) === 0) throw new TypeError('DER: element is not constructed');
  const out: DerNode[] = [];
  let offset = 0;
  while (offset < node.value.length) {
    const child = readDer(node.value, offset);
    out.push(child);
    offset += child.raw.length;
  }
  return out;
}

/**
 * What: Checks the tag of an element and returns it.
 * Why: Keeps the structure walkers short and strict.
 * Security/quality: An unexpected structure stops processing at once.
 */
export function expectTag(node: DerNode | undefined, tag: number, what: string): DerNode {
  if (node === undefined || node.tag !== tag) throw new TypeError(`DER: expected ${what}`);
  return node;
}

/**
 * What: Decodes an OBJECT IDENTIFIER into dotted form ("1.2.840…").
 * Why: Algorithms and content types are compared as text.
 * Security/quality: Refuses arcs that would not fit a safe integer.
 */
export function decodeOid(node: DerNode): string {
  expectTag(node, TAG.oid, 'OID');
  const v = node.value;
  if (v.length === 0) throw new TypeError('DER: empty OID');
  const arcs: number[] = [];
  let value = 0;
  for (const byte of v) {
    value = value * 128 + (byte & 0x7f);
    if (value > Number.MAX_SAFE_INTEGER) throw new RangeError('DER: OID arc too large');
    if ((byte & 0x80) === 0) {
      if (arcs.length === 0) {
        const first = value < 80 ? Math.floor(value / 40) : 2;
        arcs.push(first, value - first * 40);
      } else {
        arcs.push(value);
      }
      value = 0;
    }
  }
  return arcs.join('.');
}

/**
 * What: Reads an INTEGER as lower-case hex without leading zero bytes.
 * Why: Serial numbers and nonces can be longer than a JavaScript number.
 * Security/quality: Exact comparison of large values, no rounding.
 */
export function integerHex(node: DerNode): string {
  expectTag(node, TAG.integer, 'INTEGER');
  let start = 0;
  while (start < node.value.length - 1 && node.value[start] === 0) start += 1;
  return toHex(node.value.subarray(start));
}

/**
 * What: Reads a small INTEGER as a number.
 * Why: Version and status fields.
 * Security/quality: Refuses values that would not fit.
 */
export function integerValue(node: DerNode): number {
  const hex = integerHex(node);
  if (hex.length > 12) throw new RangeError('DER: integer too large');
  return Number.parseInt(hex, 16);
}

/**
 * What: Reads a GeneralizedTime ("YYYYMMDDHHMMSS[.fff]Z") as a Date.
 * Why: The time the authority states for the time-stamp.
 * Security/quality: Only the UTC form required by RFC 3161 is accepted.
 */
export function generalizedTime(node: DerNode): Date {
  expectTag(node, TAG.generalizedTime, 'GeneralizedTime');
  const text = new TextDecoder().decode(node.value);
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,6}))?Z$/u.exec(text);
  if (m === null) throw new TypeError('DER: bad GeneralizedTime');
  const ms = m[7] === undefined ? 0 : Math.round(Number(`0.${m[7]}`) * 1000);
  const date = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]), ms));
  if (Number.isNaN(date.getTime())) throw new TypeError('DER: bad GeneralizedTime');
  return date;
}

/**
 * What: Encodes one DER element from a tag and its contents.
 * Why: Builds time-stamp requests.
 * Security/quality: Uses the shortest length form, as DER requires.
 */
export function derEncode(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, p) => sum + p.length, 0);
  const lengthBytes: number[] = [];
  if (length < 0x80) {
    lengthBytes.push(length);
  } else {
    let rest = length;
    while (rest > 0) {
      lengthBytes.unshift(rest & 0xff);
      rest = Math.floor(rest / 256);
    }
    lengthBytes.unshift(0x80 | lengthBytes.length);
  }
  const out = new Uint8Array(1 + lengthBytes.length + length);
  out[0] = tag;
  out.set(lengthBytes, 1);
  let offset = 1 + lengthBytes.length;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/**
 * What: Encodes a dotted OID.
 * Why: Algorithm identifiers in requests.
 * Security/quality: Only used with constants from this code.
 */
export function encodeOid(oid: string): Uint8Array {
  const arcs = oid.split('.').map(Number);
  const values = [(arcs[0] as number) * 40 + (arcs[1] as number), ...arcs.slice(2)];
  const bytes: number[] = [];
  for (const value of values) {
    const chunk: number[] = [value & 0x7f];
    let rest = Math.floor(value / 128);
    while (rest > 0) {
      chunk.unshift(0x80 | (rest & 0x7f));
      rest = Math.floor(rest / 128);
    }
    bytes.push(...chunk);
  }
  return derEncode(TAG.oid, Uint8Array.from(bytes));
}

/**
 * What: Encodes unsigned bytes as a positive INTEGER.
 * Why: Nonces are random bytes; DER integers are signed, so a leading zero
 *   is added when the top bit is set, and extra leading zeros are removed.
 * Security/quality: Always yields a valid, positive DER integer.
 */
export function encodeUnsigned(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
  const trimmed = bytes.subarray(start);
  const body = (trimmed[0] ?? 0) & 0x80 ? Uint8Array.from([0, ...trimmed]) : trimmed.length === 0 ? Uint8Array.of(0) : trimmed;
  return derEncode(TAG.integer, body);
}

/**
 * What: Turns bytes into lower-case hex.
 * Why: Comparing and recording digests and serial numbers.
 * Security/quality: Pure helper.
 */
export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * What: Compares two byte arrays.
 * Why: Digest and nonce checks.
 * Security/quality: Compares every byte; the values are public, so constant
 *   time is not needed here.
 */
export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

/** Extension "subjectKeyIdentifier" of X.509 certificates. */
const OID_SUBJECT_KEY_ID = '2.5.29.14';

/**
 * What: Reads the subject key identifier of a DER certificate (hex).
 * Why: Trusted lists often name a service only by this identifier and the
 *   subject; matching needs it, and Node's X509Certificate does not show it.
 * Security/quality: Strict DER walk (Certificate → tbsCertificate → [3]
 *   extensions); anything unexpected gives undefined, never a guess.
 */
export function subjectKeyIdentifier(certificate: Uint8Array): string | undefined {
  try {
    const tbs = derChildren(expectTag(readDerExact(certificate), TAG.sequence, 'Certificate'))[0];
    const fields = derChildren(expectTag(tbs, TAG.sequence, 'tbsCertificate'));
    const wrapper = fields.find((f) => f.tag === 0xa3);
    if (wrapper === undefined) return undefined;
    const extensions = derChildren(expectTag(derChildren(wrapper)[0], TAG.sequence, 'Extensions'));
    for (const extension of extensions) {
      const parts = derChildren(expectTag(extension, TAG.sequence, 'Extension'));
      if (decodeOid(parts[0] as DerNode) !== OID_SUBJECT_KEY_ID) continue;
      const outer = expectTag(parts[parts.length - 1], TAG.octetString, 'extnValue');
      return toHex(expectTag(readDerExact(outer.value), TAG.octetString, 'KeyIdentifier').value);
    }
  } catch {
    return undefined;
  }
  return undefined;
}

/**
 * What: Returns the bits of the public key inside a SubjectPublicKeyInfo.
 * Why: RFC 5280 method 1 derives a key identifier as SHA-1 of these bits;
 *   computing it ourselves avoids trusting an identifier a certificate
 *   merely states.
 * Security/quality: Strict walk; the leading "unused bits" byte must be 0.
 */
export function subjectPublicKeyBits(spki: Uint8Array): Uint8Array | undefined {
  try {
    const parts = derChildren(expectTag(readDerExact(spki), TAG.sequence, 'SubjectPublicKeyInfo'));
    const bits = expectTag(parts[1], TAG.bitString, 'subjectPublicKey').value;
    return bits[0] === 0 ? bits.subarray(1) : undefined;
  } catch {
    return undefined;
  }
}
