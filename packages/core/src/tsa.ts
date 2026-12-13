/**
 * What: Builds RFC 3161 time-stamp requests and reads and checks the
 *   responses, without any network access.
 * Why: A time-stamp from an independent authority lets third parties confirm
 *   that a capture existed at a given time. Only the SHA-256 of the manifest
 *   is sent, never page content. Keeping this code free of network and Node
 *   APIs lets the command-line tool and the browser extension share it.
 * Security/quality: Responses are untrusted. They are parsed strictly (see
 *   der.ts) and checked against what was asked: same digest, same nonce,
 *   granted status, and a signed message digest that matches the signed
 *   content. Checking the signature and the certificate chain needs X.509
 *   support and is done by the caller (the command-line tool uses Node's
 *   crypto); this module returns the parts it needs.
 */
import {
  TAG, derChildren, decodeOid, derEncode, encodeOid, encodeUnsigned, expectTag, generalizedTime, integerHex,
  integerValue, readDer, readDerExact, sameBytes, toHex, type DerNode,
} from './der.ts';

/** Object identifiers used here. */
export const TSA_OID = {
  sha256: '2.16.840.1.101.3.4.2.1',
  sha384: '2.16.840.1.101.3.4.2.2',
  sha512: '2.16.840.1.101.3.4.2.3',
  signedData: '1.2.840.113549.1.7.2',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
} as const;

/** Hash names as Web Crypto and Node know them, by OID. */
const HASH_NAMES: Readonly<Record<string, string>> = {
  [TSA_OID.sha256]: 'SHA-256',
  [TSA_OID.sha384]: 'SHA-384',
  [TSA_OID.sha512]: 'SHA-512',
};

/** Raised when a response is refused or does not match the request. */
export class TimeStampError extends Error {
  override readonly name = 'TimeStampError';
}

/** The signer of a time-stamp token, as far as needed to check it. */
export interface TimeStampSigner {
  /** Serial number of the signing certificate (hex), if named that way. */
  readonly serial?: string;
  /** Issuer name of the signing certificate (DER), if named that way. */
  readonly issuer?: Uint8Array;
  /** Subject key identifier of the signing certificate, if named that way. */
  readonly keyId?: Uint8Array;
  /** Hash used for the signature, e.g. "SHA-256". */
  readonly hash: string;
  /** OID of the signature algorithm. */
  readonly signatureAlgorithm: string;
  /** The signed attributes, encoded as a SET, exactly as signed. */
  readonly signedAttributes: Uint8Array;
  readonly signature: Uint8Array;
}

/** What a granted response says, plus the parts needed to check it. */
export interface TimeStampToken {
  /** Time the authority states. */
  readonly genTime: Date;
  /** Serial number of the token (hex). */
  readonly serial: string;
  /** Policy OID of the authority. */
  readonly policy: string;
  /**
   * True if the token itself says it is a qualified electronic time-stamp
   * (ETSI EN 319 422, statement esi4-qtstStatement-1). This is the
   * authority's own claim; the trusted list confirms it.
   */
  readonly qualifiedStatement: boolean;
  /** Nonce echoed by the authority (hex), if any. */
  readonly nonce?: string;
  /** Hash algorithm and value the authority stamped. */
  readonly imprintHash: string;
  readonly imprint: Uint8Array;
  /** Certificates included in the token (DER). */
  readonly certificates: readonly Uint8Array[];
  readonly signer: TimeStampSigner;
  /** The signed content (TSTInfo) and the digest the signer states for it. */
  readonly content: Uint8Array;
  readonly contentDigest: Uint8Array;
}

/**
 * What: Builds a TimeStampReq for a SHA-256 digest.
 * Why: Asks the authority to stamp the digest and to include its
 *   certificate, so the response can be checked without further downloads.
 * Security/quality: The random nonce ties the response to this request and
 *   prevents replay of an older response.
 */
export function buildTimeStampRequest(digest: Uint8Array, nonce: Uint8Array): Uint8Array {
  if (digest.length !== 32) throw new TypeError('A SHA-256 digest has 32 bytes');
  const algorithm = derEncode(TAG.sequence, encodeOid(TSA_OID.sha256), derEncode(TAG.null));
  const imprint = derEncode(TAG.sequence, algorithm, derEncode(TAG.octetString, digest));
  return derEncode(
    TAG.sequence,
    derEncode(TAG.integer, Uint8Array.of(1)),
    imprint,
    encodeUnsigned(nonce),
    derEncode(TAG.boolean, Uint8Array.of(0xff)),
  );
}

/**
 * What: Reads the hash name from an AlgorithmIdentifier.
 * Why: Shared by the imprint and the signer.
 * Security/quality: Unknown or weak hashes (e.g. SHA-1) are refused.
 */
function hashOf(node: DerNode | undefined): string {
  const oid = decodeOid(derChildren(expectTag(node, TAG.sequence, 'AlgorithmIdentifier'))[0] as DerNode);
  const name = HASH_NAMES[oid];
  if (name === undefined) throw new TimeStampError(`Unsupported hash algorithm ${oid}`);
  return name;
}

/** Extension "qcStatements" (RFC 3739) as used in TSTInfo by ETSI EN 319 422. */
const OID_QC_STATEMENTS = '1.3.6.1.5.5.7.1.3';
/** Statement "this is a qualified electronic time-stamp" (ETSI EN 319 422, 9.1). */
export const OID_QTST_STATEMENT = '0.4.0.19422.1.1';

/**
 * What: Tells whether the TSTInfo extensions hold the ETSI statement that
 *   the time-stamp is qualified.
 * Why: A qualified authority marks its qualified tokens this way. Reading it
 *   gives a signed claim of the authority, better than the user's word but
 *   weaker than a match in the EU trusted list.
 * Security/quality: Unreadable extensions count as "no statement" rather
 *   than breaking the time-stamp check; the statement is accepted inside
 *   qcStatements (as the standard says) and, leniently, as an extension of
 *   its own.
 */
export function hasQtstStatement(extensions: DerNode): boolean {
  try {
    for (const extension of derChildren(extensions)) {
      const parts = derChildren(expectTag(extension, TAG.sequence, 'Extension'));
      const oid = decodeOid(parts[0] as DerNode);
      if (oid === OID_QTST_STATEMENT) return true;
      if (oid !== OID_QC_STATEMENTS) continue;
      const value = expectTag(parts[parts.length - 1], TAG.octetString, 'extnValue').value;
      for (const statement of derChildren(expectTag(readDerExact(value), TAG.sequence, 'QCStatements'))) {
        const id = derChildren(expectTag(statement, TAG.sequence, 'QCStatement'))[0];
        if (id !== undefined && decodeOid(id) === OID_QTST_STATEMENT) return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * What: Reads the TSTInfo structure.
 * Why: It holds the stamped digest, the time and the nonce.
 * Security/quality: Strict field order; optional fields are recognised by tag.
 */
export function readTstInfo(bytes: Uint8Array): Pick<TimeStampToken, 'genTime' | 'serial' | 'policy' | 'nonce' | 'imprintHash' | 'imprint' | 'qualifiedStatement'> {
  const fields = derChildren(expectTag(readDerExact(bytes), TAG.sequence, 'TSTInfo'));
  if (integerValue(fields[0] as DerNode) !== 1) throw new TimeStampError('Unsupported TSTInfo version');
  const policy = decodeOid(fields[1] as DerNode);
  const imprintParts = derChildren(expectTag(fields[2], TAG.sequence, 'MessageImprint'));
  const imprintHash = hashOf(imprintParts[0]);
  const imprint = expectTag(imprintParts[1], TAG.octetString, 'imprint').value;
  const serial = integerHex(fields[3] as DerNode);
  const genTime = generalizedTime(fields[4] as DerNode);
  let nonce: string | undefined;
  let qualifiedStatement = false;
  for (const field of fields.slice(5)) {
    if (field.tag === TAG.integer) nonce = integerHex(field);
    // [1] IMPLICIT Extensions
    if (field.tag === 0xa1) qualifiedStatement = hasQtstStatement(field);
  }
  return { genTime, serial, policy, imprintHash, imprint, qualifiedStatement, ...(nonce === undefined ? {} : { nonce }) };
}

/**
 * What: Reads the signer and the message digest it signed.
 * Why: Needed to check that the signed attributes cover this very TSTInfo.
 * Security/quality: Signed attributes are required (RFC 3161 needs them);
 *   the SET is re-tagged exactly as the signature covers it.
 */
function readSigner(node: DerNode | undefined): { signer: TimeStampSigner; contentDigest: Uint8Array } {
  const parts = derChildren(expectTag(node, TAG.sequence, 'SignerInfo'));
  const sid = parts[1] as DerNode;
  let id: Pick<TimeStampSigner, 'serial' | 'issuer' | 'keyId'>;
  if (sid.tag === TAG.sequence) {
    const [issuer, serial] = derChildren(sid);
    id = { issuer: (issuer as DerNode).raw, serial: integerHex(serial as DerNode) };
  } else if (sid.tag === 0x80) {
    id = { keyId: sid.value };
  } else {
    throw new TimeStampError('Unknown signer identifier');
  }
  const hash = hashOf(parts[2]);
  const attrs = parts[3];
  if (attrs === undefined || attrs.tag !== 0xa0) throw new TimeStampError('Signed attributes are missing');
  const signedAttributes = Uint8Array.from(attrs.raw);
  signedAttributes[0] = TAG.set;
  let contentDigest: Uint8Array | undefined;
  let contentType: string | undefined;
  for (const attr of derChildren(attrs)) {
    const [type, values] = derChildren(expectTag(attr, TAG.sequence, 'Attribute'));
    const oid = decodeOid(type as DerNode);
    const first = derChildren(expectTag(values, TAG.set, 'attribute values'))[0];
    if (oid === TSA_OID.messageDigest) contentDigest = expectTag(first, TAG.octetString, 'messageDigest').value;
    if (oid === TSA_OID.contentType) contentType = decodeOid(first as DerNode);
  }
  if (contentDigest === undefined) throw new TimeStampError('Signed message digest is missing');
  if (contentType !== TSA_OID.tstInfo) throw new TimeStampError('Signed content type is not a time-stamp');
  const algorithm = derChildren(expectTag(parts[4], TAG.sequence, 'signatureAlgorithm'))[0] as DerNode;
  const signature = expectTag(parts[5], TAG.octetString, 'signature').value;
  return {
    signer: { ...id, hash, signatureAlgorithm: decodeOid(algorithm), signedAttributes, signature },
    contentDigest,
  };
}

/**
 * What: Reads a TimeStampResp (the ".tsr" file) and returns its token.
 * Why: One entry point for fresh responses and for files read back later.
 * Security/quality: Refused responses throw with the authority's status, so
 *   a failure is never mistaken for a time-stamp.
 */
export function readTimeStampResponse(bytes: Uint8Array): TimeStampToken {
  const parts = derChildren(expectTag(readDerExact(bytes), TAG.sequence, 'TimeStampResp'));
  const statusInfo = derChildren(expectTag(parts[0], TAG.sequence, 'PKIStatusInfo'));
  const status = integerValue(statusInfo[0] as DerNode);
  if (status !== 0 && status !== 1) throw new TimeStampError(`The authority refused the request (status ${status})`);
  const contentInfo = derChildren(expectTag(parts[1], TAG.sequence, 'ContentInfo'));
  if (decodeOid(contentInfo[0] as DerNode) !== TSA_OID.signedData) throw new TimeStampError('Token is not signed data');
  const signedData = derChildren(expectTag(derChildren(expectTag(contentInfo[1], 0xa0, '[0] content'))[0], TAG.sequence, 'SignedData'));
  const encap = derChildren(expectTag(signedData[2], TAG.sequence, 'EncapsulatedContentInfo'));
  if (decodeOid(encap[0] as DerNode) !== TSA_OID.tstInfo) throw new TimeStampError('Token does not hold TSTInfo');
  const content = expectTag(derChildren(expectTag(encap[1], 0xa0, '[0] eContent'))[0], TAG.octetString, 'eContent').value;
  const certificates: Uint8Array[] = [];
  let signerInfos: DerNode | undefined;
  for (const field of signedData.slice(3)) {
    if (field.tag === 0xa0) for (const cert of derChildren(field)) if (cert.tag === TAG.sequence) certificates.push(cert.raw);
    if (field.tag === TAG.set) signerInfos = field;
  }
  const signers = derChildren(expectTag(signerInfos, TAG.set, 'SignerInfos'));
  if (signers.length !== 1) throw new TimeStampError('Expected exactly one signer');
  const { signer, contentDigest } = readSigner(signers[0]);
  return { ...readTstInfo(content), certificates, signer, content, contentDigest };
}

/**
 * What: Checks that a token stamps the given digest, answers the given nonce,
 *   and that its signed message digest matches its content.
 * Why: Without these checks a server could return a valid token for some
 *   other document, or an old response could be replayed.
 * Security/quality: Throws TimeStampError on any mismatch. The signature
 *   itself is checked by the caller.
 */
export async function checkTimeStamp(token: TimeStampToken, digest: Uint8Array, nonce?: Uint8Array): Promise<void> {
  if (token.imprintHash !== 'SHA-256' || !sameBytes(token.imprint, digest)) {
    throw new TimeStampError('The time-stamp is for a different file');
  }
  if (nonce !== undefined) {
    const expected = integerHex(readDer(encodeUnsigned(nonce)));
    if (token.nonce !== expected) throw new TimeStampError('The time-stamp answers a different request');
  }
  const actual = new Uint8Array(await globalThis.crypto.subtle.digest(token.signer.hash, new Uint8Array(token.content)));
  if (!sameBytes(actual, token.contentDigest)) throw new TimeStampError('The signed digest does not match the time-stamp');
}

/** Re-exported for callers that record serial numbers or digests. */
export { toHex };

/** Named curves for ECDSA keys, by OID. */
const CURVES: Readonly<Record<string, { readonly name: string; readonly size: number }>> = {
  '1.2.840.10045.3.1.7': { name: 'P-256', size: 32 },
  '1.3.132.0.34': { name: 'P-384', size: 48 },
  '1.3.132.0.35': { name: 'P-521', size: 66 },
};

/**
 * What: Reads serial number and public key (SubjectPublicKeyInfo) from a
 *   certificate.
 * Why: To find the signer's certificate and check the token's signature.
 * Security/quality: Strict structure walk; a certificate that does not fit
 *   throws.
 */
function certificateKey(der: Uint8Array): { serial: string; spki: Uint8Array; keyType: string; curve?: string } {
  const tbs = derChildren(expectTag(derChildren(expectTag(readDerExact(der), TAG.sequence, 'Certificate'))[0], TAG.sequence, 'tbsCertificate'));
  const offset = tbs[0]?.tag === 0xa0 ? 1 : 0;
  const serial = integerHex(tbs[offset] as DerNode);
  const spki = expectTag(tbs[offset + 5], TAG.sequence, 'SubjectPublicKeyInfo');
  const alg = derChildren(expectTag(derChildren(spki)[0], TAG.sequence, 'AlgorithmIdentifier'));
  const keyType = decodeOid(alg[0] as DerNode);
  const curve = alg[1]?.tag === TAG.oid ? decodeOid(alg[1]) : undefined;
  return { serial, spki: spki.raw, keyType, ...(curve === undefined ? {} : { curve }) };
}

/**
 * What: Converts a DER ECDSA signature (SEQUENCE of r and s) to the raw
 *   r||s form Web Crypto expects.
 * Why: CMS stores ECDSA signatures in DER.
 * Security/quality: Each half is padded or trimmed to the curve size.
 */
function ecdsaRaw(signature: Uint8Array, size: number): Uint8Array {
  const [r, s] = derChildren(expectTag(readDerExact(signature), TAG.sequence, 'ECDSA signature')).map((n) => expectTag(n, TAG.integer, 'INTEGER').value);
  const out = new Uint8Array(size * 2);
  for (const [i, part] of [r, s].entries()) {
    const trimmed = (part as Uint8Array).subarray(Math.max(0, (part as Uint8Array).length - size));
    out.set(trimmed, size * (i + 1) - trimmed.length);
  }
  return out;
}

/**
 * What: Checks the token's signature over its signed attributes with the
 *   public key of the signing certificate included in the token.
 * Why: Finds damaged tokens and tokens whose signed parts were changed.
 *   Works with Web Crypto, so also inside the browser extension. It does
 *   NOT prove who made the token: a forger can include a certificate of
 *   their own. Only the chain check up to a trusted root (command line,
 *   "validate") proves that.
 * Security/quality: RSA (PKCS #1 v1.5) and ECDSA only; anything else is
 *   refused. This does not prove who the certificate belongs to: the chain
 *   up to a trusted root is checked by the command line ("validate").
 */
export async function verifyTokenSignature(token: TimeStampToken): Promise<void> {
  const serial = token.signer.serial?.replace(/^0+/u, '');
  const certs = token.certificates.map((der) => {
    try {
      return certificateKey(der);
    } catch {
      return undefined;
    }
  });
  const cert = certs.find((c) => c !== undefined && serial !== undefined && c.serial.replace(/^0+/u, '') === serial);
  if (cert === undefined) throw new TimeStampError('The signing certificate is missing from the time-stamp');
  const subtle = globalThis.crypto.subtle;
  const data = new Uint8Array(token.signer.signedAttributes);
  const signature = new Uint8Array(token.signer.signature);
  let ok: boolean;
  if (cert.keyType === '1.2.840.113549.1.1.1' && /^1\.2\.840\.113549\.1\.1\.(1|11|12|13)$/u.test(token.signer.signatureAlgorithm)) {
    const key = await subtle.importKey('spki', new Uint8Array(cert.spki), { name: 'RSASSA-PKCS1-v1_5', hash: token.signer.hash }, false, ['verify']);
    ok = await subtle.verify('RSASSA-PKCS1-v1_5', key, signature, data);
  } else if (cert.keyType === '1.2.840.10045.2.1' && cert.curve !== undefined && CURVES[cert.curve] !== undefined) {
    const curve = CURVES[cert.curve] as { name: string; size: number };
    const key = await subtle.importKey('spki', new Uint8Array(cert.spki), { name: 'ECDSA', namedCurve: curve.name }, false, ['verify']);
    ok = await subtle.verify({ name: 'ECDSA', hash: token.signer.hash }, key, new Uint8Array(ecdsaRaw(signature, curve.size)), data);
  } else {
    throw new TimeStampError('Unsupported signature algorithm');
  }
  if (!ok) throw new TimeStampError('The signature of the time-stamp is not valid');
}
