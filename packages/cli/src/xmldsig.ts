/**
 * What: Checks the enveloped XML signature (XAdES) of a trusted list: both
 *   references (the whole document and the signed properties) and the
 *   signature value, against keys the caller already trusts.
 * Why: The EU trusted lists say which time-stamp authorities are
 *   qualified. Only a list whose signature checks out, with a key from a
 *   trusted source, may be believed.
 * Security/quality: Built against "signature wrapping": exactly one
 *   signature, a direct child of the root; exactly two references, one
 *   with URI="" (whole document, enveloped) and one to the signed
 *   properties inside this very signature; only the expected transforms.
 *   The certificate inside the signature (KeyInfo) is never trusted: the
 *   value is checked with the keys the caller gives. All later reading
 *   happens on the same tree that was checked.
 */
import { constants, createHash, verify, type KeyObject } from 'node:crypto';
import { attributeOf, childElements, exclusiveC14n, onlyChild, textOf, type XmlDocument, type XmlElement } from '@print-to-pdf/core';

export const DS = 'http://www.w3.org/2000/09/xmldsig#';
const XADES_132 = 'http://uri.etsi.org/01903/v1.3.2#';
const EXC_C14N_NS = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
const SIGNED_PROPERTIES_TYPE = 'http://uri.etsi.org/01903#SignedProperties';

/** Digest methods accepted for references (no SHA-1). */
const DIGESTS: Readonly<Record<string, string>> = {
  'http://www.w3.org/2001/04/xmlenc#sha256': 'sha256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384': 'sha384',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'sha512',
};

/** Signature methods accepted (no SHA-1). */
const SIGNATURES: Readonly<Record<string, { hash: string; kind: 'rsa' | 'pss' | 'ecdsa'; salt?: number }>> = {
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256': { hash: 'sha256', kind: 'rsa' },
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384': { hash: 'sha384', kind: 'rsa' },
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512': { hash: 'sha512', kind: 'rsa' },
  'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1': { hash: 'sha256', kind: 'pss', salt: 32 },
  'http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1': { hash: 'sha384', kind: 'pss', salt: 48 },
  'http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1': { hash: 'sha512', kind: 'pss', salt: 64 },
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256': { hash: 'sha256', kind: 'ecdsa' },
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384': { hash: 'sha384', kind: 'ecdsa' },
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512': { hash: 'sha512', kind: 'ecdsa' },
};

/** A key the caller trusts, with a name for messages. */
export interface TrustedKey {
  readonly publicKey: KeyObject;
  readonly label: string;
}

/** Result of a good check. */
export interface SignedXml {
  /** Label of the key that made the signature. */
  readonly signer: string;
  /** Signing time stated in the signed properties, if any. */
  readonly signingTime?: string;
}

/** A signature that does not check out; the message says why. */
export class SignatureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SignatureError';
  }
}

/** Collects every element below (and including) `element`. */
function* allElements(element: XmlElement): Generator<XmlElement> {
  yield element;
  for (const child of element.children) if (child.kind === 'element') yield* allElements(child);
}

/** Reads a required single child, or throws. */
function need(element: XmlElement, namespace: string, local: string): XmlElement {
  const found = onlyChild(element, namespace, local);
  if (found === undefined) throw new SignatureError(`"${local}" is missing`);
  return found;
}

/** Algorithm attribute of a required child. */
function algorithmOf(element: XmlElement, local: string): string {
  return attributeOf(need(element, DS, local), 'Algorithm') ?? '';
}

/**
 * What: Reads the prefix list of an exclusive canonicalisation step.
 * Why: Signers may ask to keep some namespaces as in inclusive mode.
 * Security/quality: Only the standard InclusiveNamespaces element counts.
 */
function prefixList(method: XmlElement): string[] {
  const list = onlyChild(method, EXC_C14N_NS, 'InclusiveNamespaces');
  const value = list === undefined ? '' : (attributeOf(list, 'PrefixList') ?? '');
  return value.split(/\s+/u).filter((p) => p !== '');
}

/**
 * What: Checks the transforms of a reference.
 * Why: Only the transforms trusted lists use are accepted; others (XPath,
 *   XSLT) could select a different part of the document than expected.
 * Security/quality: Exact sequence required; returns the prefix list of
 *   the canonicalisation step.
 */
function transformsOf(reference: XmlElement, enveloped: boolean): string[] {
  const steps = childElements(need(reference, DS, 'Transforms'), DS, 'Transform');
  const expected = enveloped ? [ENVELOPED, EXC_C14N] : [EXC_C14N];
  const algorithms = steps.map((s) => attributeOf(s, 'Algorithm') ?? '');
  if (algorithms.length !== expected.length || algorithms.some((a, i) => a !== expected[i])) {
    throw new SignatureError(`Unexpected transforms: ${algorithms.join(', ') || '(none)'}`);
  }
  return prefixList(steps[steps.length - 1] as XmlElement);
}

/**
 * What: Compares a reference's digest with the canonical form of its data.
 * Why: Proves the data is what the signer signed.
 * Security/quality: Only digests from the allowed list; exact comparison.
 */
function checkDigest(reference: XmlElement, canonical: string): void {
  const hash = DIGESTS[algorithmOf(reference, 'DigestMethod')];
  if (hash === undefined) throw new SignatureError('Unsupported digest method');
  const want = textOf(need(reference, DS, 'DigestValue')).replace(/\s+/gu, '');
  const got = createHash(hash).update(canonical, 'utf8').digest('base64');
  if (got !== want) throw new SignatureError('A signed part was changed (digest does not match)');
}

/**
 * What: Fully checks the signature of a parsed trusted list.
 * Why: Entry point used for the list of lists and every national list.
 * Security/quality: See the module comment. Throws SignatureError with a
 *   short reason on the first problem.
 */
export function verifySignedXml(doc: XmlDocument, trusted: readonly TrustedKey[]): SignedXml {
  const signatures = [...allElements(doc.root)].filter((e) => e.namespace === DS && e.local === 'Signature');
  if (signatures.length !== 1) throw new SignatureError(`Expected one signature, found ${signatures.length}`);
  const signature = signatures[0] as XmlElement;
  if (signature.parent !== doc.root) throw new SignatureError('The signature is not where it belongs');

  const signedInfo = need(signature, DS, 'SignedInfo');
  const c14nMethod = need(signedInfo, DS, 'CanonicalizationMethod');
  if (attributeOf(c14nMethod, 'Algorithm') !== EXC_C14N) throw new SignatureError('Unsupported canonicalisation');
  const method = SIGNATURES[algorithmOf(signedInfo, 'SignatureMethod')];
  if (method === undefined) throw new SignatureError('Unsupported signature method');

  const references = childElements(signedInfo, DS, 'Reference');
  if (references.length !== 2) throw new SignatureError(`Expected two references, found ${references.length}`);
  const whole = references.filter((r) => attributeOf(r, 'URI') === '');
  const props = references.filter((r) => attributeOf(r, 'Type') === SIGNED_PROPERTIES_TYPE);
  if (whole.length !== 1 || props.length !== 1 || whole[0] === props[0]) throw new SignatureError('Unexpected references');

  // Reference 1: the whole document without the signature.
  const wholeRef = whole[0] as XmlElement;
  checkDigest(wholeRef, exclusiveC14n(doc.root, { exclude: signature, inclusivePrefixes: transformsOf(wholeRef, true) }));

  // Reference 2: the signed properties, which must sit inside this signature.
  const propsRef = props[0] as XmlElement;
  const uri = attributeOf(propsRef, 'URI') ?? '';
  if (!uri.startsWith('#') || uri.length < 2) throw new SignatureError('Unexpected reference to the signed properties');
  const id = uri.slice(1);
  const targets = [...allElements(doc.root)].filter((e) => e.attributes.some((a) => a.namespace === '' && (a.local === 'Id' || a.local === 'ID' || a.local === 'id') && a.value === id));
  if (targets.length !== 1) throw new SignatureError('The signed properties are missing or not unique');
  const signedProperties = targets[0] as XmlElement;
  if (signedProperties.local !== 'SignedProperties' || ![...allElements(signature)].includes(signedProperties)) {
    throw new SignatureError('The signed properties are not part of the signature');
  }
  checkDigest(propsRef, exclusiveC14n(signedProperties, { inclusivePrefixes: transformsOf(propsRef, false) }));

  // The signature value over SignedInfo.
  const data = Buffer.from(exclusiveC14n(signedInfo, { inclusivePrefixes: prefixList(c14nMethod) }), 'utf8');
  const value = Buffer.from(textOf(need(signature, DS, 'SignatureValue')).replace(/\s+/gu, ''), 'base64');
  for (const key of trusted) {
    let ok = false;
    try {
      if (method.kind === 'ecdsa') ok = verify(method.hash, data, { key: key.publicKey, dsaEncoding: 'ieee-p1363' }, value);
      else if (method.kind === 'pss') ok = verify(method.hash, data, { key: key.publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: method.salt ?? 32 }, value);
      else ok = verify(method.hash, data, key.publicKey, value);
    } catch {
      ok = false; // a key of another type simply does not match
    }
    if (ok) {
      const time = [...allElements(signedProperties)].find((e) => (e.namespace === XADES_132 || e.namespace.startsWith('http://uri.etsi.org/01903/')) && e.local === 'SigningTime');
      return time === undefined ? { signer: key.label } : { signer: key.label, signingTime: textOf(time).trim() };
    }
  }
  throw new SignatureError('The signature was not made with a trusted key');
}
