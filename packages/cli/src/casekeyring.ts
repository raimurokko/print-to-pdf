/**
 * What: Works out every key a user holds for an encrypted case (case key
 *   from passphrase or shares, the case's own key, personal keys) and
 *   decides whether the case's signing key can be trusted.
 * Why: Every key holder's command needs exactly the same rules; differing
 *   copies of these rules were where reviews found gaps.
 * Security/quality: Keys stay in memory; a signing key is trusted only if
 *   it is anchored by the case key or a known fingerprint.
 */

import { execFile } from 'node:child_process';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { identityToRecipient } from 'age-encryption';
import { combine } from 'shamir-secret-sharing';
import { CASE_FILE } from '@print-to-pdf/core';
import { fileKeyOf, joinKeys, KeyError, openWithKey, parseSecret, type Envelope, type OpeningKeys } from './casekeys.ts';
import { fingerprintOf, normaliseFingerprint, publicKeyOfSecret, recipientHashes, type SigningInfo, type SigningSecret, type Snapshot } from './casesign.ts';
import { CASEKEY_PASS, CASE_RECIPIENT, type CaseKeyShare, type CaseKeys, CryptError, OWN_KEY_SCHEMA, SHARES, SIGNING_AGE, type Share, envelopeName, sha } from './caseformat.ts';
import { readPlainText } from './plainfile.ts';

/** Runs the age program to decrypt with a plugin identity file. */
export async function ageProgram(data: Uint8Array, identityFile: string): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const child = execFile('age', ['--decrypt', '-i', identityFile], { encoding: 'buffer', maxBuffer: 4 * 1024 * 1024 * 1024, timeout: 300_000 }, (error, stdout) => {
      if (error) reject(new CryptError('age-program', (error as Error).message.slice(0, 200)));
      else resolve(new Uint8Array(stdout));
    });
    child.stdin?.end(Buffer.from(data));
  });
}

/**
 * What: Rebuilds the shared identity from k plain shares.
 * Why: Variant A (emergency, unsealing, deletion) and variant B (always).
 * Security/quality: Every share must belong to this case and the same
 *   shared key, with distinct indexes; the result must match the recorded
 *   recipient hash, so a wrong or forged share is found before any use.
 */
export async function sharedIdentity(caseId: string, shares: readonly string[], recorded: readonly string[]): Promise<string> {
  const parsed = shares.map((t) => JSON.parse(t) as Share);
  const first = parsed[0];
  if (first === undefined) throw new CryptError('bad-share', 'none');
  for (const s of parsed) {
    if (s.schema !== 'print-to-pdf/case-key-share' || s.caseId !== caseId || s.sharedRecipientSha256 !== first.sharedRecipientSha256 || s.k !== first.k) throw new CryptError('bad-share', `${s.index}`);
  }
  if (new Set(parsed.map((s) => s.index)).size !== parsed.length || parsed.length < first.k) throw new CryptError('bad-share', `${parsed.length}/${first.k}`);
  const identity = new TextDecoder().decode(await combine(parsed.slice(0, first.k).map((s) => new Uint8Array(Buffer.from(s.share, 'base64')))));
  if (!identity.startsWith('AGE-SECRET-KEY-PQ-1')) throw new CryptError('bad-share', 'combine');
  const recipient = await identityToRecipient(identity);
  if (sha(recipient) !== first.sharedRecipientSha256 || !recorded.includes(sha(recipient))) throw new CryptError('bad-share', 'recipient');
  return identity;
}

/**
 * What: Rebuilds the symmetric case key from k plain shares (format 2).
 * Why: Variants A and B open with shares of the case key.
 * Security/quality: Shares must belong to this case and the same key, with
 *   distinct indexes; the result must have the recorded hash.
 */
async function caseKeyFromShares(caseId: string, shares: readonly string[], expectedK?: number): Promise<string> {
  let parsed: CaseKeyShare[];
  try {
    parsed = shares.map((t) => JSON.parse(t) as CaseKeyShare);
  } catch {
    throw new CryptError('bad-share', 'not a key share');
  }
  const first = parsed[0];
  if (first === undefined) throw new CryptError('bad-share', 'none');
  const k = expectedK ?? first.k;
  for (const x of parsed) if (x.schema !== 'print-to-pdf/case-key-share' || x.schemaVersion !== 2 || x.caseId !== caseId || x.caseKeySha256 !== first.caseKeySha256 || x.k !== k) throw new CryptError('bad-share', `${x.index}`);
  // The same share given twice (under any index) counts once: the Shamir
  // x-coordinate is the last byte of the share itself.
  const byX = new Map<number, Uint8Array>();
  for (const x of parsed) {
    const bytes = new Uint8Array(Buffer.from(x.share, 'base64'));
    if (bytes.length < 2) throw new CryptError('bad-share', `${x.index}`);
    byX.set(bytes[bytes.length - 1] as number, bytes);
  }
  const distinct = [...byX.values()];
  if (distinct.length < k) throw new CryptError('bad-share', `${distinct.length}/${k}`);
  // A damaged share among the first k must not block opening when more
  // shares were given: every k-subset is tried (bounded), and only a result
  // with the recorded hash counts.
  const subsets = (from: number, size: number): number[][] => (size === 0 ? [[]] : from >= distinct.length ? [] : [...subsets(from + 1, size - 1).map((s) => [from, ...s]), ...subsets(from + 1, size)]);
  for (const pick of subsets(0, k).slice(0, 1000)) {
    try {
      const key = new TextDecoder().decode(await combine(pick.map((i) => distinct[i] as Uint8Array)));
      if (key.startsWith('ptp-ck1-') && sha(key) === first.caseKeySha256) return key;
    } catch {
      // try the next subset
    }
  }
  throw new CryptError('bad-share', 'combine');
}

/**
 * What: Works out every key the user holds for a format 2 case: the case
 *   key (given, from the passphrase or from shares), the case's own
 *   recipient that the case key unlocks, and personal keys.
 * Why: Opening and resealing need the same keys.
 * Security/quality: A wrong passphrase or case key is reported as such;
 *   keys stay in memory only.
 */
async function openingKeys(dir: string, caseId: string, keys: CaseKeys, external?: (data: Uint8Array) => Promise<Uint8Array>, env: NodeJS.ProcessEnv = process.env): Promise<OpeningKeys> {
  return (await openingKeysWithOwn(dir, caseId, keys, external, env)).opening;
}

/**
 * What: Reads the key shares sealed to holders that the given personal keys
 *   open (shares/<i>.age with their envelopes).
 * Why: Holders of sealed shares pass their own key file; without this only
 *   plain share files could be used.
 * Security/quality: Only envelopes of the shares folder are tried; a share
 *   that a key does not open is skipped silently.
 */
async function holderShares(dir: string, personal: OpeningKeys, env: NodeJS.ProcessEnv): Promise<string[]> {
  if ((personal.pqIdentities ?? []).length === 0 && (personal.mceSecretKeys ?? []).length === 0 && personal.pqExternal === undefined) return [];
  const found: string[] = [];
  for (const n of (await readdir(join(dir, SHARES)).catch(() => [] as string[])).filter((x) => /^\d+\.age$/u.test(x))) {
    const name = `${SHARES}/${n}`;
    const envelope = await readFile(join(dir, envelopeName(name)), 'utf8').then((t) => JSON.parse(t) as Envelope, () => undefined);
    if (envelope?.file !== name) continue;
    const fileKey = await fileKeyOf(envelope, personal, env).catch((error: unknown) => {
      if (error instanceof KeyError && error.reason === 'no-mceliece') throw error;
      return undefined;
    });
    if (fileKey === undefined) continue;
    found.push(new TextDecoder().decode(await openWithKey(new Uint8Array(await readFile(join(dir, name))), fileKey)));
  }
  return found;
}

/**
 * What: Reads the content of the case's own key: the secret, and (since
 *   signatures exist) the signing public key the case was made with.
 * Why: Older cases hold the bare secret; newer ones a small record.
 * Security/quality: The content was opened with the case key, so the
 *   signing public key in it is authentic.
 */
export function ownKeyOf(text: string): { secret: string; signingPublicKey?: string } {
  // Older cases hold the key itself (age text or a key file, which is JSON
  // of another kind); newer ones a record of this schema.
  let r: { schema?: string; secret?: string; signingPublicKey?: string } | undefined;
  try {
    r = JSON.parse(text) as typeof r;
  } catch {
    r = undefined;
  }
  if (r?.schema !== OWN_KEY_SCHEMA) return { secret: text };
  if (typeof r.secret !== 'string') throw new CryptError('wrong-key', 'case key');
  return { secret: r.secret, ...(typeof r.signingPublicKey === 'string' ? { signingPublicKey: r.signingPublicKey } : {}) };
}

/** Like openingKeys, but also returns the case's own keys on their own. */
export async function openingKeysWithOwn(dir: string, caseId: string, keys: CaseKeys, external?: (data: Uint8Array) => Promise<Uint8Array>, env: NodeJS.ProcessEnv = process.env): Promise<{ opening: OpeningKeys; own: OpeningKeys; ownSigningPublicKey?: string }> {
  let caseKey: string | undefined = keys.caseKeys?.[0];
  if (keys.passphrase !== undefined) {
    try {
      caseKey = new TextDecoder().decode(await openWithKey(new Uint8Array(await readFile(join(dir, CASEKEY_PASS))), keys.passphrase));
    } catch {
      throw new CryptError('wrong-key', 'passphrase');
    }
  }
  const personal: OpeningKeys = joinKeys({ pqIdentities: keys.identities ?? [], mceSecretKeys: keys.mceSecretKeys ?? [] }, external === undefined ? {} : { pqExternal: external });
  const info = await readPlainText(join(dir, CASE_FILE)).then((t) => JSON.parse(t) as { encrypted?: { shares?: { k?: number } } }, () => undefined);
  const k = info?.encrypted?.shares?.k;
  const sealed = k === undefined ? [] : await holderShares(dir, personal, env);
  const allShares = [...(keys.shares ?? []), ...sealed];
  if ((keys.shares ?? []).length > 0 || (k !== undefined && sealed.length >= k)) caseKey = await caseKeyFromShares(caseId, allShares, k);
  let own: OpeningKeys = {};
  let ownSigningPublicKey: string | undefined;
  if (caseKey !== undefined) {
    const wrapped = await readFile(join(dir, CASE_RECIPIENT)).catch(() => undefined);
    if (wrapped !== undefined) {
      try {
        const record = ownKeyOf(new TextDecoder().decode(await openWithKey(new Uint8Array(wrapped), caseKey)));
        own = parseSecret(record.secret);
        ownSigningPublicKey = record.signingPublicKey;
      } catch {
        throw new CryptError('wrong-key', 'case key');
      }
    }
  }
  return { opening: joinKeys(own, caseKey === undefined ? {} : { caseKey }, personal), own, ...(ownSigningPublicKey === undefined ? {} : { ownSigningPublicKey }) };
}

/**
 * What: Opens the case's signing key and makes sure it can be trusted:
 *   it is the key case.json names, it was made for the recipients and the
 *   case.json found now, and it is anchored outside the folder.
 * Why: A key holder must never sign a state an attacker prepared: a
 *   swapped signing key, a planted one, or a changed recipient list that
 *   someone made look signed by deleting the signatures.
 * Security/quality:
 *   - Anchored means: opened through the case key (no attacker without
 *     the case key can wrap a key that way), or matching the fingerprint
 *     the user gave or this device pinned. Opened only through a public
 *     recipient and with no fingerprint, it is not trusted.
 *   - The encrypted record names the recipient files and case.json it was
 *     made for; any difference is refused.
 *   - The secret stays in memory only.
 */
export async function trustedSigning(dir: string, caseId: string, snapshot: Snapshot, opening: OpeningKeys, expected: string | undefined, env: NodeJS.ProcessEnv): Promise<SigningSecret> {
  const info = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as { encrypted?: { signing?: SigningInfo } };
  const signing = info.encrypted?.signing;
  if (signing === undefined) throw new CryptError('not-anchored', 'no signing key');
  const envelope = await readFile(join(dir, envelopeName(SIGNING_AGE)), 'utf8').then(
    (t) => {
      try {
        return JSON.parse(t) as Envelope | null;
      } catch {
        // A damaged envelope is a finding, not a missing key.
        throw new CryptError('signing-key-swapped', envelopeName(SIGNING_AGE));
      }
    },
    () => undefined,
  );
  if (envelope?.file !== SIGNING_AGE) throw new CryptError('not-anchored', 'no signing key');
  let fileKey: string | undefined;
  let byCaseKey = false;
  if (envelope.caseKey !== undefined && opening.caseKey !== undefined) {
    fileKey = await openWithKey(new Uint8Array(Buffer.from(envelope.caseKey, 'base64')), opening.caseKey).then((k) => new TextDecoder().decode(k), () => undefined);
    byCaseKey = fileKey !== undefined;
  }
  // In a case with a case key every real signing key is wrapped to it; one
  // that the case key does not open was put there by someone else.
  if (opening.caseKey !== undefined && !byCaseKey) throw new CryptError('signing-key-swapped', SIGNING_AGE);
  fileKey ??= await fileKeyOf(envelope, opening, env).catch(() => undefined);
  if (fileKey === undefined) throw new CryptError('not-anchored', 'the keys given do not open the signing key');
  let record: SigningSecret;
  try {
    record = JSON.parse(new TextDecoder().decode(await openWithKey(new Uint8Array(await readFile(join(dir, SIGNING_AGE))), fileKey))) as SigningSecret;
  } catch {
    throw new CryptError('signing-key-swapped', 'unreadable');
  }
  if (record.schema !== 'print-to-pdf/case-signing-key' || record.caseId !== caseId || publicKeyOfSecret(record.secretKey) !== record.publicKey || record.publicKey !== signing.publicKey) throw new CryptError('signing-key-swapped', SIGNING_AGE);
  const byFingerprint = expected !== undefined && normaliseFingerprint(expected) === fingerprintOf(caseId, signing);
  if (expected !== undefined && !byFingerprint) throw new CryptError('signature', 'fingerprint-mismatch');
  if (!byCaseKey && !byFingerprint) throw new CryptError('not-anchored', 'pass --case-fingerprint');
  if (JSON.stringify(recipientHashes(snapshot)) !== JSON.stringify(record.recipients)) throw new CryptError('state-changed', 'recipients');
  if (sha(snapshot.caseJson) !== record.caseJsonSha256) throw new CryptError('state-changed', CASE_FILE);
  return record;
}

/**
 * What: Resolves the keys a user gave for a case and tells whether the
 *   public part was downgraded (case.json names no signing key, or another
 *   one, than the case's own key records).
 * Why: Opening, resealing, rekeying, signing and destroying all need this
 *   one answer; a copy per command drifted apart before.
 * Security/quality: The record in the case's own key is wrapped with the
 *   case key, so only someone with that key could change it; without the
 *   case key there is nothing to compare and no downgrade is reported.
 */
export async function resolveKeys(dir: string, info: { readonly caseId: string; readonly encrypted?: { readonly signing?: SigningInfo } }, keys: CaseKeys, external?: (data: Uint8Array) => Promise<Uint8Array>, env: NodeJS.ProcessEnv = process.env): Promise<{ opening: OpeningKeys; own: OpeningKeys; downgrade?: 'no-signing' | 'signing-key-swapped' }> {
  const { opening, own, ownSigningPublicKey } = await openingKeysWithOwn(dir, info.caseId, keys, external, env);
  const named = info.encrypted?.signing?.publicKey;
  const downgrade = ownSigningPublicKey === undefined || named === ownSigningPublicKey ? undefined : named === undefined ? ('no-signing' as const) : ('signing-key-swapped' as const);
  return { opening, own, ...(downgrade === undefined ? {} : { downgrade }) };
}

/**
 * What: The error for a downgraded public part, the same for every command.
 * Why: One message per cause, wherever it is found.
 * Security/quality: Both causes stop the command; nothing is signed.
 */
export function downgradeError(downgrade: 'no-signing' | 'signing-key-swapped'): CryptError {
  return downgrade === 'no-signing' ? new CryptError('state-changed', 'signing key removed from case.json') : new CryptError('signing-key-swapped', CASE_FILE);
}
