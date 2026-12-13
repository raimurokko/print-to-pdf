/**
 * What: A small, strict XML reader with namespace support. It turns a
 *   document into a tree of elements, text and comments.
 * Why: The EU trusted lists are signed XML documents. Checking their
 *   signature needs the exact tree (for canonicalisation), and Node has no
 *   XML parser. A reader that only supports what signed lists use is far
 *   smaller and easier to check than a general one.
 * Security/quality: Input is untrusted. Document type declarations are
 *   refused, so there are no external entities (XXE) and no entity bombs;
 *   only the five built-in entities and character references are known.
 *   Processing instructions (other than the XML declaration) are refused.
 *   Size, nesting depth and attribute count are limited. Text must be valid
 *   UTF-8. Every name must be well-formed and every prefix declared; on any
 *   doubt the reader throws instead of guessing.
 */

/** Namespace of the "xml" prefix, bound by definition. */
export const XML_NAMESPACE = 'http://www.w3.org/XML/1998/namespace';
/** Namespace of "xmlns" declarations. */
const XMLNS_NAMESPACE = 'http://www.w3.org/2000/xmlns/';

/** An attribute (not a namespace declaration). */
export interface XmlAttribute {
  readonly name: string;
  readonly prefix: string;
  readonly local: string;
  /** Namespace URI; "" for attributes without a prefix. */
  readonly namespace: string;
  readonly value: string;
}

/** An element with its own namespace declarations and children. */
export interface XmlElement {
  readonly kind: 'element';
  readonly name: string;
  readonly prefix: string;
  readonly local: string;
  /** Namespace URI; "" if the element is in no namespace. */
  readonly namespace: string;
  readonly attributes: readonly XmlAttribute[];
  /** Declarations written on this element: prefix ("" = default) to URI. */
  readonly declarations: ReadonlyMap<string, string>;
  /** All bindings in scope here, the element's own included. */
  readonly scope: ReadonlyMap<string, string>;
  readonly children: readonly XmlNode[];
  readonly parent: XmlElement | undefined;
}

/** Character data; CDATA sections are read as text. */
export interface XmlText {
  readonly kind: 'text';
  readonly value: string;
}

/** A comment (kept so it can be left out on purpose). */
export interface XmlComment {
  readonly kind: 'comment';
  readonly value: string;
}

export type XmlNode = XmlElement | XmlText | XmlComment;

/** A parsed document: its single root element. */
export interface XmlDocument {
  readonly root: XmlElement;
}

/** Reader limits; the defaults fit the largest national trusted lists. */
export interface XmlLimits {
  readonly maxBytes: number;
  readonly maxDepth: number;
  readonly maxAttributes: number;
}

export const DEFAULT_XML_LIMITS: XmlLimits = Object.freeze({ maxBytes: 64 * 1024 * 1024, maxDepth: 128, maxAttributes: 64 });

/** A document that is not well-formed or uses a refused feature. */
export class XmlError extends Error {
  constructor(message: string, offset?: number) {
    super(offset === undefined ? message : `${message} (at character ${offset})`);
    this.name = 'XmlError';
  }
}

// Name characters as in XML 1.0 (fifth edition), without the colon: prefix
// and local part are checked separately.
const NAME_START = 'A-Z_a-z\\u00C0-\\u00D6\\u00D8-\\u00F6\\u00F8-\\u02FF\\u0370-\\u037D\\u037F-\\u1FFF\\u200C-\\u200D\\u2070-\\u218F\\u2C00-\\u2FEF\\u3001-\\uD7FF\\uF900-\\uFDCF\\uFDF0-\\uFFFD\\u{10000}-\\u{EFFFF}';
const NAME_CHAR = `${NAME_START}\\-.0-9\\u00B7\\u0300-\\u036F\\u203F-\\u2040`;
const NC_NAME = new RegExp(`^[${NAME_START}][${NAME_CHAR}]*$`, 'u');
/** Characters allowed in an XML 1.0 document. */
const BAD_CHAR = /[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u;

/** Sticky patterns used while scanning a start tag. */
const TAG_NAME = /[^\s/>]+/uy;
const SPACE = /\s*/uy;
const ATTRIBUTE = /([^\s=/>]+)\s*=\s*(["'])/uy;

/**
 * What: Matches a sticky pattern at a position.
 * Why: Scanning in place avoids copying parts of a large document.
 * Security/quality: Pure; returns null when nothing matches there.
 */
function matchAt(pattern: RegExp, text: string, at: number): RegExpExecArray | null {
  pattern.lastIndex = at;
  return pattern.exec(text);
}

/** Mutable element while reading. */
interface Building {
  kind: 'element';
  name: string;
  prefix: string;
  local: string;
  namespace: string;
  attributes: XmlAttribute[];
  declarations: Map<string, string>;
  scope: Map<string, string>;
  children: XmlNode[];
  parent: XmlElement | undefined;
}

/**
 * What: Splits a qualified name into prefix and local part.
 * Why: Namespaces are resolved by prefix.
 * Security/quality: Both parts must be well-formed names; at most one colon.
 */
function splitName(name: string, at: number): { prefix: string; local: string } {
  const colon = name.indexOf(':');
  const prefix = colon === -1 ? '' : name.slice(0, colon);
  const local = colon === -1 ? name : name.slice(colon + 1);
  if ((prefix !== '' && !NC_NAME.test(prefix)) || !NC_NAME.test(local)) throw new XmlError(`Bad name "${name}"`, at);
  return { prefix, local };
}

/**
 * What: Replaces entity and character references in text or attributes.
 * Why: The tree holds the real characters, as canonicalisation needs.
 * Security/quality: Only &lt; &gt; &amp; &quot; &apos; and numeric
 *   references to allowed characters are accepted; anything else throws.
 */
function decodeReferences(raw: string, at: number): string {
  if (!raw.includes('&')) return raw;
  return raw.replace(/&([^;&]*);?/gu, (whole, body: string) => {
    if (!whole.endsWith(';')) throw new XmlError('Unfinished reference', at);
    switch (body) {
      case 'lt': return '<';
      case 'gt': return '>';
      case 'amp': return '&';
      case 'quot': return '"';
      case 'apos': return "'";
    }
    const hex = /^#x([0-9A-Fa-f]{1,6})$/u.exec(body);
    const dec = /^#([0-9]{1,7})$/u.exec(body);
    const code = hex !== null ? Number.parseInt(hex[1] as string, 16) : dec !== null ? Number.parseInt(dec[1] as string, 10) : -1;
    if (code < 0) throw new XmlError(`Unknown entity "&${body};"`, at);
    if (code > 0x10ffff) throw new XmlError('Character reference out of range', at);
    const char = String.fromCodePoint(code);
    if (BAD_CHAR.test(char)) throw new XmlError('Character reference to a forbidden character', at);
    return char;
  });
}

/**
 * What: Reads a whole document.
 * Why: Entry point for signed lists.
 * Security/quality: See the module comment. Line ends are normalised to
 *   "\n" first, as the XML standard requires, so canonical forms match.
 */
export function parseXml(bytes: Uint8Array, limits: XmlLimits = DEFAULT_XML_LIMITS): XmlDocument {
  if (bytes.length > limits.maxBytes) throw new XmlError('Document too large');
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    throw new XmlError('Document is not valid UTF-8');
  }
  text = text.replace(/\r\n?/gu, '\n');
  if (BAD_CHAR.test(text)) throw new XmlError('Document holds a forbidden character');
  let pos = 0;

  // XML declaration: only version 1.0 and UTF-8 are accepted.
  if (text.startsWith('<?xml')) {
    const end = text.indexOf('?>');
    if (end === -1) throw new XmlError('Unfinished XML declaration', 0);
    const decl = text.slice(5, end);
    if (!/^\s+version\s*=\s*(["'])1\.0\1(\s+encoding\s*=\s*(["'])utf-8\3)?(\s+standalone\s*=\s*(["'])(yes|no)\5)?\s*$/iu.test(decl)) {
      throw new XmlError('Unsupported XML declaration', 0);
    }
    pos = end + 2;
  }

  const rootScope = new Map<string, string>([['xml', XML_NAMESPACE]]);
  const stack: Building[] = [];
  let root: XmlElement | undefined;

  const pushText = (value: string, at: number): void => {
    const top = stack[stack.length - 1];
    if (top === undefined) {
      if (value.trim() !== '') throw new XmlError('Text outside the root element', at);
      return;
    }
    const last = top.children[top.children.length - 1];
    if (last !== undefined && last.kind === 'text') top.children[top.children.length - 1] = { kind: 'text', value: last.value + value };
    else top.children.push({ kind: 'text', value });
  };

  while (pos < text.length) {
    const lt = text.indexOf('<', pos);
    if (lt === -1) {
      pushText(decodeReferences(text.slice(pos), pos), pos);
      if (text.slice(pos).includes(']]>')) throw new XmlError('"]]>" in text', pos);
      break;
    }
    if (lt > pos) {
      const raw = text.slice(pos, lt);
      if (raw.includes(']]>')) throw new XmlError('"]]>" in text', pos);
      pushText(decodeReferences(raw, pos), pos);
    }
    pos = lt;
    if (text.startsWith('<!--', pos)) {
      const end = text.indexOf('-->', pos + 4);
      if (end === -1) throw new XmlError('Unfinished comment', pos);
      const value = text.slice(pos + 4, end);
      if (value.includes('--') || value.endsWith('-')) throw new XmlError('"--" inside a comment', pos);
      const top = stack[stack.length - 1];
      if (top !== undefined) top.children.push({ kind: 'comment', value });
      pos = end + 3;
      continue;
    }
    if (text.startsWith('<![CDATA[', pos)) {
      const end = text.indexOf(']]>', pos + 9);
      if (end === -1 || stack.length === 0) throw new XmlError('Bad CDATA section', pos);
      pushText(text.slice(pos + 9, end), pos);
      pos = end + 3;
      continue;
    }
    if (text.startsWith('<!', pos)) throw new XmlError('Document type declarations are not accepted', pos);
    if (text.startsWith('<?', pos)) throw new XmlError('Processing instructions are not accepted', pos);
    if (text.startsWith('</', pos)) {
      const end = text.indexOf('>', pos);
      if (end === -1) throw new XmlError('Unfinished end tag', pos);
      const name = text.slice(pos + 2, end).trimEnd();
      const open = stack.pop();
      if (open === undefined || open.name !== name) throw new XmlError(`End tag "${name}" does not match`, pos);
      const done = open as XmlElement;
      if (stack.length === 0) {
        if (root !== undefined) throw new XmlError('More than one root element', pos);
        root = done;
      }
      pos = end + 1;
      continue;
    }

    // Start tag.
    if (root !== undefined) throw new XmlError('More than one root element', pos);
    const tagStart = pos;
    pos += 1;
    const nameMatch = matchAt(TAG_NAME, text, pos);
    if (nameMatch === null) throw new XmlError('Missing element name', pos);
    const name = nameMatch[0];
    pos += name.length;
    const raw: Array<{ name: string; value: string; at: number }> = [];
    let selfClosing = false;
    for (;;) {
      const ws = matchAt(SPACE, text, pos)?.[0] ?? '';
      pos += ws.length;
      if (text.startsWith('/>', pos)) {
        selfClosing = true;
        pos += 2;
        break;
      }
      if (text[pos] === '>') {
        pos += 1;
        break;
      }
      if (ws === '' || pos >= text.length) throw new XmlError('Bad start tag', tagStart);
      const attr = matchAt(ATTRIBUTE, text, pos);
      if (attr === null) throw new XmlError('Bad attribute', pos);
      const quote = attr[2] as string;
      const valueStart = pos + attr[0].length;
      const valueEnd = text.indexOf(quote, valueStart);
      if (valueEnd === -1) throw new XmlError('Unfinished attribute value', pos);
      const rawValue = text.slice(valueStart, valueEnd);
      if (rawValue.includes('<')) throw new XmlError('"<" in an attribute value', pos);
      // Attribute value normalisation for CDATA attributes (no DTD): literal
      // white space becomes a space; character references stay as they are.
      const value = decodeReferences(rawValue.replace(/[\t\n]/gu, ' '), pos);
      raw.push({ name: attr[1] as string, value, at: pos });
      if (raw.length > limits.maxAttributes) throw new XmlError('Too many attributes', tagStart);
      pos = valueEnd + 1;
    }
    if (stack.length >= limits.maxDepth) throw new XmlError('Elements nested too deeply', tagStart);

    const parent = stack[stack.length - 1] as XmlElement | undefined;
    const scope = new Map(parent?.scope ?? rootScope);
    const declarations = new Map<string, string>();
    const seen = new Set<string>();
    for (const a of raw) {
      if (seen.has(a.name)) throw new XmlError(`Attribute "${a.name}" given twice`, a.at);
      seen.add(a.name);
      if (a.name === 'xmlns' || a.name.startsWith('xmlns:')) {
        const prefix = a.name === 'xmlns' ? '' : a.name.slice(6);
        if (prefix !== '' && (!NC_NAME.test(prefix) || a.value === '')) throw new XmlError('Bad namespace declaration', a.at);
        if (prefix === 'xmlns' || (prefix === 'xml') !== (a.value === XML_NAMESPACE) || a.value === XMLNS_NAMESPACE) {
          throw new XmlError('Reserved namespace misused', a.at);
        }
        declarations.set(prefix, a.value);
        scope.set(prefix, a.value);
      }
    }
    const resolve = (prefix: string, at: number, isAttribute: boolean): string => {
      if (prefix === '' && isAttribute) return '';
      const uri = scope.get(prefix);
      if (uri === undefined) {
        if (prefix === '') return '';
        throw new XmlError(`Prefix "${prefix}" is not declared`, at);
      }
      return uri;
    };
    const elementName = splitName(name, tagStart);
    const attributes: XmlAttribute[] = [];
    const expanded = new Set<string>();
    for (const a of raw) {
      if (a.name === 'xmlns' || a.name.startsWith('xmlns:')) continue;
      const parts = splitName(a.name, a.at);
      const namespace = resolve(parts.prefix, a.at, true);
      const key = `${namespace} ${parts.local}`;
      if (expanded.has(key)) throw new XmlError(`Attribute "${a.name}" given twice`, a.at);
      expanded.add(key);
      attributes.push({ name: a.name, prefix: parts.prefix, local: parts.local, namespace, value: a.value });
    }
    const element: Building = {
      kind: 'element',
      name,
      prefix: elementName.prefix,
      local: elementName.local,
      namespace: resolve(elementName.prefix, tagStart, false),
      attributes,
      declarations,
      scope,
      children: [],
      parent,
    };
    if (parent !== undefined) (parent as unknown as Building).children.push(element as XmlElement);
    if (selfClosing) {
      if (parent === undefined) root = element as XmlElement;
    } else {
      stack.push(element);
    }
  }
  if (stack.length > 0) throw new XmlError('Document ends inside an element');
  if (root === undefined) throw new XmlError('No root element');
  return { root };
}

/**
 * What: Lists the child elements of an element, optionally only those with
 *   a given namespace and local name.
 * Why: Reading the trusted lists walks the tree by expanded names.
 * Security/quality: Matching uses the namespace URI, never the prefix, so
 *   a document cannot fool the reader by choosing other prefixes.
 */
export function childElements(element: XmlElement, namespace?: string, local?: string): XmlElement[] {
  const out: XmlElement[] = [];
  for (const child of element.children) {
    if (child.kind !== 'element') continue;
    if (namespace !== undefined && child.namespace !== namespace) continue;
    if (local !== undefined && child.local !== local) continue;
    out.push(child);
  }
  return out;
}

/**
 * What: Returns the one child with the given expanded name, or undefined.
 * Why: Most fields of a trusted list occur at most once.
 * Security/quality: More than one match throws, so a duplicated field
 *   cannot pick which value is read.
 */
export function onlyChild(element: XmlElement, namespace: string, local: string): XmlElement | undefined {
  const found = childElements(element, namespace, local);
  if (found.length > 1) throw new XmlError(`"${local}" occurs more than once in "${element.local}"`);
  return found[0];
}

/**
 * What: Joins the text of an element and all its descendants.
 * Why: Values such as URIs or certificates are plain text content.
 * Security/quality: Comments are skipped, as the signature does not cover
 *   them (the signed form has no comments either).
 */
export function textOf(element: XmlElement): string {
  let out = '';
  for (const child of element.children) {
    if (child.kind === 'text') out += child.value;
    else if (child.kind === 'element') out += textOf(child);
  }
  return out;
}

/** Value of an attribute without namespace, if present. */
export function attributeOf(element: XmlElement, local: string): string | undefined {
  return element.attributes.find((a) => a.namespace === '' && a.local === local)?.value;
}
