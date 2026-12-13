/**
 * What: Exclusive XML canonicalisation (W3C "Exclusive XML Canonicalization
 *   Version 1.0", without comments) of an element and its descendants,
 *   optionally leaving out one element (the signature itself).
 * Why: An XML signature is not computed over the file as stored but over
 *   its canonical form. All EU trusted lists and the list of lists use this
 *   method for the signed data, the signed properties and SignedInfo.
 * Security/quality: Works on the tree of the strict reader (xml.ts), never
 *   on raw text. Only namespaces an element or its attributes actually use
 *   are written, so a declaration elsewhere in the document cannot change
 *   the result. Escaping follows the standard exactly; ordering uses
 *   Unicode code points.
 */
import type { XmlElement } from './xml.ts';

/** Options for one canonicalisation. */
export interface C14nOptions {
  /** An element to leave out with all its content (enveloped signature). */
  readonly exclude?: XmlElement;
  /**
   * Prefixes treated as in inclusive canonicalisation ("#default" for the
   * default namespace), from an InclusiveNamespaces PrefixList.
   */
  readonly inclusivePrefixes?: readonly string[];
}

/**
 * What: Compares two strings by Unicode code points.
 * Why: The standard orders by code points; JavaScript compares UTF-16 units,
 *   which differs for characters outside the basic plane.
 * Security/quality: Pure and total.
 */
function compareCodePoints(a: string, b: string): number {
  const x = Array.from(a);
  const y = Array.from(b);
  const n = Math.min(x.length, y.length);
  for (let i = 0; i < n; i += 1) {
    const d = (x[i] as string).codePointAt(0)! - (y[i] as string).codePointAt(0)!;
    if (d !== 0) return d;
  }
  return x.length - y.length;
}

/** Escapes text content as the standard says. */
function escapeText(value: string): string {
  return value.replace(/[&<>\r]/gu, (c) => (c === '&' ? '&amp;' : c === '<' ? '&lt;' : c === '>' ? '&gt;' : '&#xD;'));
}

/** Escapes an attribute value as the standard says. */
function escapeAttribute(value: string): string {
  return value.replace(/[&<"\t\n\r]/gu, (c) =>
    c === '&' ? '&amp;' : c === '<' ? '&lt;' : c === '"' ? '&quot;' : c === '\t' ? '&#x9;' : c === '\n' ? '&#xA;' : '&#xD;',
  );
}

/**
 * What: Writes the canonical form of `apex` and its content.
 * Why: Used for the whole document (apex = root, the signature left out),
 *   for the signed properties and for SignedInfo.
 * Security/quality: An apex's ancestors are not part of the output, so
 *   rendering starts with no namespaces; each element declares what it
 *   uses unless its nearest written ancestor already declared the same.
 */
export function exclusiveC14n(apex: XmlElement, options: C14nOptions = {}): string {
  const out: string[] = [];
  const inclusive = (options.inclusivePrefixes ?? []).map((p) => (p === '#default' ? '' : p));

  const render = (element: XmlElement, rendered: ReadonlyMap<string, string>): void => {
    if (element === options.exclude) return;
    const used = new Set<string>([element.prefix]);
    for (const a of element.attributes) {
      if (a.prefix !== '' && a.prefix !== 'xml') used.add(a.prefix);
    }
    for (const p of inclusive) {
      if (element.scope.has(p)) used.add(p);
    }
    const declarations: Array<[string, string]> = [];
    for (const prefix of used) {
      if (prefix === 'xml') continue;
      const uri = element.scope.get(prefix) ?? '';
      const before = rendered.get(prefix) ?? '';
      if (prefix === '' ? uri !== before : uri !== '' && rendered.get(prefix) !== uri) declarations.push([prefix, uri]);
    }
    declarations.sort((a, b) => compareCodePoints(a[0], b[0]));
    let inner = rendered;
    if (declarations.length > 0) {
      const next = new Map(rendered);
      for (const [prefix, uri] of declarations) next.set(prefix, uri);
      inner = next;
    }
    out.push('<', element.name);
    for (const [prefix, uri] of declarations) out.push(prefix === '' ? ' xmlns="' : ` xmlns:${prefix}="`, escapeAttribute(uri), '"');
    const attributes = [...element.attributes].sort((a, b) => compareCodePoints(a.namespace, b.namespace) || compareCodePoints(a.local, b.local));
    for (const a of attributes) out.push(' ', a.name, '="', escapeAttribute(a.value), '"');
    out.push('>');
    for (const child of element.children) {
      if (child.kind === 'text') out.push(escapeText(child.value));
      else if (child.kind === 'element') render(child, inner);
    }
    out.push('</', element.name, '>');
  };

  render(apex, new Map());
  return out.join('');
}
