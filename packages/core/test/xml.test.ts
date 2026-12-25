/**
 * What: Tests for the strict XML reader and for exclusive canonicalisation.
 * Why: Both decide whether a signed trusted list is believed. The reader
 *   must refuse dangerous or doubtful input; the canonical form must be
 *   byte-exact.
 * Security/quality: Covers external entities, entity bombs, processing
 *   instructions, undeclared prefixes, duplicate attributes, limits, and
 *   the escaping and namespace rules of the standard.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { exclusiveC14n } from '../src/c14n.ts';
import { attributeOf, childElements, onlyChild, parseXml, textOf, XmlError, type XmlElement } from '../src/xml.ts';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const parse = (s: string) => parseXml(enc(s));

describe('XML reader', () => {
  it('reads elements, attributes, namespaces, text and CDATA', () => {
    const doc = parse('<?xml version="1.0" encoding="UTF-8"?>\n<a:r xmlns:a="urn:a" xmlns="urn:d" k="1 &amp; 2"><c>x &lt; y<![CDATA[ <raw> ]]>&#x41;&#66;</c></a:r>');
    assert.equal(doc.root.namespace, 'urn:a');
    assert.equal(doc.root.local, 'r');
    assert.equal(attributeOf(doc.root, 'k'), '1 & 2');
    const c = onlyChild(doc.root, 'urn:d', 'c') as XmlElement;
    assert.equal(textOf(c), 'x < y <raw> AB');
  });

  it('normalises line ends and white space in attribute values', () => {
    const doc = parse('<r a="x\r\ny\tz" b="&#xA;"><t>1\r\n2\r3</t></r>');
    assert.equal(attributeOf(doc.root, 'a'), 'x y z');
    assert.equal(attributeOf(doc.root, 'b'), '\n');
    assert.equal(textOf(childElements(doc.root)[0] as XmlElement), '1\n2\n3');
  });

  it('refuses document types, so no external entities and no entity bombs', () => {
    const xxe = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>';
    assert.throws(() => parse(xxe), XmlError);
    const bomb = '<!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><r>&b;</r>';
    assert.throws(() => parse(bomb), XmlError);
    assert.throws(() => parse('<r>&nbsp;</r>'), /Unknown entity/u);
  });

  it('refuses processing instructions and other doubtful input', () => {
    const bad = [
      '<r><?php echo 1; ?></r>',
      '<?xml-stylesheet href="x"?><r/>',
      '<r a="1" a="2"/>',
      '<r xmlns:p="urn:x" xmlns:q="urn:x" p:a="1" q:a="2"/>',
      '<p:r/>',
      '<r><a></b></r>',
      '<r/><r/>',
      'text<r/>',
      '<r a="<"/>',
      '<r>]]></r>',
      '<r><!-- a -- b --></r>',
      '<r>&#0;</r>',
      '<r xmlns:xml="urn:other"/>',
      '<r',
      '<?xml version="1.1"?><r/>',
      '<?xml version="1.0" encoding="ISO-8859-1"?><r/>',
    ];
    for (const input of bad) assert.throws(() => parse(input), XmlError, input);
    assert.throws(() => parseXml(Uint8Array.of(0x3c, 0x72, 0x3e, 0xff, 0x3c, 0x2f, 0x72, 0x3e)), /UTF-8/u);
  });

  it('keeps to its limits', () => {
    const deep = `${'<a>'.repeat(20)}${'</a>'.repeat(20)}`;
    assert.throws(() => parseXml(enc(deep), { maxBytes: 1000, maxDepth: 10, maxAttributes: 5 }), /nested/u);
    assert.throws(() => parseXml(enc('<r a="1" b="2" c="3"/>'), { maxBytes: 1000, maxDepth: 10, maxAttributes: 2 }), /attributes/u);
    assert.throws(() => parseXml(enc('<r/>'), { maxBytes: 3, maxDepth: 10, maxAttributes: 2 }), /too large/u);
  });

  it('reads long white space inside tags and a byte order mark', () => {
    const doc = parseXml(enc(`\ufeff<r${' '.repeat(5000)}a="1"\n${' '.repeat(300)}/>`));
    assert.equal(attributeOf(doc.root, 'a'), '1');
  });

  it('refuses a field that occurs twice where one is expected', () => {
    const doc = parse('<r><x>1</x><x>2</x></r>');
    assert.throws(() => onlyChild(doc.root, '', 'x'), XmlError);
  });
});

describe('exclusive canonicalisation', () => {
  it('sorts attributes, escapes values and writes empty elements in full', () => {
    const doc = parse('<r b="2" a="&quot;&#9;&#xA;&#xD;&lt;&gt;&amp;"><e/>a&gt;b&#xD;</r>');
    assert.equal(exclusiveC14n(doc.root), '<r a="&quot;&#x9;&#xA;&#xD;&lt;>&amp;" b="2"><e></e>a&gt;b&#xD;</r>');
  });

  it('writes only namespaces that are used, once, where first needed', () => {
    const doc = parse('<a:r xmlns:a="urn:a" xmlns:b="urn:b" xmlns:unused="urn:u"><a:c b:k="1"><a:d/></a:c></a:r>');
    assert.equal(exclusiveC14n(doc.root), '<a:r xmlns:a="urn:a"><a:c xmlns:b="urn:b" b:k="1"><a:d></a:d></a:c></a:r>');
  });

  it('sorts attributes by namespace URI first, unprefixed ones first', () => {
    const doc = parse('<r xmlns:z="urn:a" xmlns:a="urn:z" a:x="1" z:y="2" b="3"/>');
    assert.equal(exclusiveC14n(doc.root), '<r xmlns:a="urn:z" xmlns:z="urn:a" b="3" z:y="2" a:x="1"></r>');
  });

  it('undeclares the default namespace when a child leaves it', () => {
    const doc = parse('<r xmlns="urn:d"><c xmlns=""><e/></c></r>');
    assert.equal(exclusiveC14n(doc.root), '<r xmlns="urn:d"><c xmlns=""><e></e></c></r>');
  });

  it('declares inherited namespaces on a sub-tree apex and drops comments', () => {
    const doc = parse('<a:r xmlns:a="urn:a"><a:p Id="x"><!-- note -->v</a:p></a:r>');
    const p = childElements(doc.root)[0] as XmlElement;
    assert.equal(exclusiveC14n(p), '<a:p xmlns:a="urn:a" Id="x">v</a:p>');
  });

  it('leaves out an excluded element with its content', () => {
    const doc = parse('<r><keep/>\n<drop><x/></drop>\n</r>');
    const drop = childElements(doc.root)[1] as XmlElement;
    assert.equal(exclusiveC14n(doc.root, { exclude: drop }), '<r><keep></keep>\n\n</r>');
  });

  it('keeps prefixes from an inclusive prefix list', () => {
    const doc = parse('<r xmlns:k="urn:k"><c/></r>');
    assert.equal(exclusiveC14n(doc.root, { inclusivePrefixes: ['k'] }), '<r xmlns:k="urn:k"><c></c></r>');
  });
});
