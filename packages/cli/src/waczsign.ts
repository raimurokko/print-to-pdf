/**
 * What: Signs web archives (WACZ) and checks their signatures following
 *   "WACZ Signing and Verification" 0.1.0, anonymous mode: ECDSA with the
 *   P-384 curve and SHA-256 over the text "sha256:<hex>" of datapackage.json,
 *   signature as raw r||s and public key as SPKI, both in standard Base64.
 *   Also makes a new key pair.
 * Why: Replay tools (ReplayWeb.page) and other archives can then see that
 *   the package is whole and who holds the key. A team that publishes its
 *   public key lets others attribute archives to it. The time of the capture
 *   is proven separately by the time-stamp over the capture's manifest.
 * Security/quality: The private key comes only from a reference (keychain,
 *   Secret Service, Windows Credential Manager or an environment variable),
 *   is read once per run and never written to logs or files; only P-384 keys
 *   are accepted. Archives are untrusted: the ZIP reader checks sizes and
 *   names, and a signature is valid only if the hash in it matches the
 *   datapackage that is actually in the archive.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import type { WaczSigner } from '@print-to-pdf/core';
import { openZip } from './zip.ts';

/** Name of the standard and mode, as written into the evidence record. */
export const WACZ_SIGNING_STANDARD = 'WACZ Signing and Verification 0.1.0 (anonymous)';

/**
 * What: Reads a private key given as PEM or as one line of Base64 (PKCS #8).
 * Why: Keychains and environment variables hold one line more easily than
 *   a PEM block, so both are accepted.
 * Security/quality: Only private EC keys on P-384 pass; error messages
 *   never contain the key.
 */
export function loadWaczKey(text: string): KeyObject {
  const value = text.trim();
  let key: KeyObject;
  try {
    key = value.startsWith('-----BEGIN') ? createPrivateKey(value) : createPrivateKey({ key: Buffer.from(value, 'base64'), format: 'der', type: 'pkcs8' });
  } catch {
    throw new Error('not a private key (PKCS #8, PEM or Base64)');
  }
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'secp384r1') throw new Error('the key must be ECDSA on the P-384 curve');
  return key;
}

/**
 * What: The public key of a private key, as Base64 SPKI and its SHA-256.
 * Why: The record names the key by its hash; the archive carries the key.
 * Security/quality: Derived from the private key, never read separately.
 */
export function publicKeyOf(key: KeyObject): { readonly base64: string; readonly sha256: string } {
  const der = createPublicKey(key).export({ type: 'spki', format: 'der' });
  return { base64: der.toString('base64'), sha256: createHash('sha256').update(der).digest('hex') };
}

/**
 * What: Makes a signer for buildWacz from a private key.
 * Why: Keeps the key in this module; core only sees the signature.
 * Security/quality: Raw r||s ("ieee-p1363"), as WebCrypto writes and checks.
 */
export function waczSigner(key: KeyObject): WaczSigner {
  const { base64 } = publicKeyOf(key);
  return async (hash) => ({
    signature: sign('sha256', Buffer.from(hash, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }).toString('base64'),
    publicKey: base64,
  });
}

/**
 * What: Makes a new P-384 key pair and writes the private key, as one line
 *   of Base64, to a new file only the user may read.
 * Why: Users need a key without learning OpenSSL; one line fits a keychain
 *   entry or an environment variable.
 * Security/quality: The file must not exist yet and gets mode 0600; the
 *   private key is not printed. The caller tells the user to move it into a
 *   keychain and delete the file.
 */
export async function writeNewWaczKey(path: string): Promise<{ readonly publicKey: string; readonly sha256: string }> {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const line = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  await writeFile(path, `${line}\n`, { flag: 'wx', mode: 0o600 });
  const pub = publicKeyOf(privateKey);
  return { publicKey: pub.base64, sha256: pub.sha256 };
}

/** Result of checking the signature of one WACZ. */
export type WaczSignatureCheck =
  | { readonly status: 'none' }
  | { readonly status: 'valid'; readonly publicKeySha256: string; readonly created: string }
  | { readonly status: 'invalid'; readonly problem: string };

/**
 * What: Checks the anonymous signature of a WACZ, if it has one.
 * Why: "validate" should confirm what a replay tool would show, with the
 *   key's hash so it can be compared with a published key.
 * Security/quality: Steps of the standard: the datapackage in the archive
 *   must have the hash named in datapackage-digest.json and in the signed
 *   data; "created" must match the datapackage; only the fields of the
 *   anonymous format are allowed; the signature must verify with the key.
 *   Whether the key belongs to someone is for the reader to judge.
 */
export function checkWaczSignature(wacz: Uint8Array): WaczSignatureCheck {
  try {
    const zip = openZip(wacz);
    const digestBytes = zip.read('datapackage-digest.json');
    const datapackage = zip.read('datapackage.json');
    if (digestBytes === undefined || datapackage === undefined) return { status: 'invalid', problem: 'datapackage files missing' };
    const digest = JSON.parse(new TextDecoder().decode(digestBytes)) as { hash?: unknown; signedData?: Record<string, unknown> };
    const signed = digest.signedData;
    if (signed === undefined) return { status: 'none' };
    const actual = `sha256:${createHash('sha256').update(datapackage).digest('hex')}`;
    if (digest.hash !== actual || signed['hash'] !== actual) return { status: 'invalid', problem: 'hash does not match datapackage.json' };
    const allowed = new Set(['hash', 'created', 'software', 'version', 'signature', 'publicKey']);
    if (Object.keys(signed).some((k) => !allowed.has(k))) return { status: 'invalid', problem: 'not the anonymous format (other fields present)' };
    const created = (JSON.parse(new TextDecoder().decode(datapackage)) as { created?: unknown }).created;
    if (typeof signed['created'] !== 'string' || signed['created'] !== created) return { status: 'invalid', problem: '"created" differs from datapackage.json' };
    if (typeof signed['signature'] !== 'string' || typeof signed['publicKey'] !== 'string') return { status: 'invalid', problem: 'signature or key missing' };
    const der = Buffer.from(signed['publicKey'], 'base64');
    const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ec') return { status: 'invalid', problem: 'not an ECDSA key' };
    const ok = verify('sha256', Buffer.from(actual, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signed['signature'], 'base64'));
    if (!ok) return { status: 'invalid', problem: 'signature does not verify' };
    return { status: 'valid', publicKeySha256: createHash('sha256').update(der).digest('hex'), created: signed['created'] };
  } catch (error) {
    return { status: 'invalid', problem: (error as Error).message.slice(0, 200) };
  }
}
