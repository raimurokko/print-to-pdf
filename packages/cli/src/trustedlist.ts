/**
 * What: Confirms from the EU trusted lists that a time-stamp was made by a
 *   qualified time-stamp service (eIDAS) that held "granted" status at the
 *   stamped time. Loads the EU list of trusted lists (LOTL) and the national
 *   list of the authority's country, checks both signatures and searches
 *   the services.
 * Why: Only a qualified electronic time-stamp has the legal presumption of
 *   accurate time and data integrity (eIDAS Art. 41(2)). Whether a service
 *   is qualified, and since when, is stated in the trusted lists; neither
 *   the user's word nor the authority's own claim is enough in court.
 * Security/quality: The LOTL is only believed if signed with a key whose
 *   SHA-256 fingerprint was published in the Official Journal of the EU;
 *   national lists only with keys the checked LOTL names for that country.
 *   Downloads go to the fixed LOTL address and to the addresses inside the
 *   checked LOTL, over HTTPS only, with size and time limits. Nothing about
 *   the capture is sent: only the lists are fetched. Lists are cached for a
 *   day in the user's cache folder; a cached list is checked again on every
 *   use, so a changed file in the cache is noticed.
 */
import { createHash, X509Certificate } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { attributeOf, childElements, onlyChild, parseXml, subjectPublicKeyBits, textOf, XML_NAMESPACE, type XmlDocument, type XmlElement } from '@print-to-pdf/core';
import { cacheFolder } from './adblock.ts';
import { DS, verifySignedXml, type TrustedKey } from './xmldsig.ts';

/** Fixed address of the EU list of trusted lists. */
export const LOTL_URL = 'https://ec.europa.eu/tools/lotl/eu-lotl.xml';

/**
 * SHA-256 fingerprints of the certificates that may sign the LOTL, as
 * published in the Official Journal of the EU, C/2026/1944
 * (https://eur-lex.europa.eu/eli/C/2026/1944/oj, annex). A new publication
 * needs a new release of this tool.
 */
export const LOTL_SIGNER_SHA256: readonly string[] = Object.freeze([
  'c0641c4f7d56c431b1c924742db7fce9c1eef7d7fd212113a2768486b3abcdc5',
  'e0a620fbb6747362bb933ac44169d676a553444716cf5f31605f12a22b8396b1',
  'df7e29360c34b2b8d6d5f40325c1d4d12c9922cecd33b7407674a74b2b3ca1e5',
  'b63d416744e7098bf9ec2caa596a93bc2468e37f8284ba65ecc061711bcbaa18',
  '236103f03a8031ae8f47f9059bf8de38564cdbfebedde4a597d50f8980aa653b',
  'd2064fdd70f6982dcc516b86d9d5c56aea939417c624b2e478c0b29de54f8474',
]);
/** Where the fingerprints were published. */
export const LOTL_ANCHOR = 'OJ C/2026/1944';
/**
 * Sequence number of the pivot LOTL that announced exactly these keys
 * (eu-lotl-pivot-378.xml). Only later pivots are followed.
 */
export const LOTL_ANCHOR_SEQUENCE = 378;
/** Address pattern of pivot LOTLs; nothing else is fetched for them. */
const PIVOT_URL = /^https:\/\/ec\.europa\.eu\/tools\/lotl\/eu-lotl-pivot-(\d{1,6})\.xml$/u;
/** At most this many pivots are followed in one go. */
const MAX_PIVOTS = 12;

const TSL = 'http://uri.etsi.org/02231/v2#';
const TSL_MIME = 'application/vnd.etsi.tsl+xml';
const QTST = 'http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST';
const GRANTED = 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted';
/** Largest list accepted; the largest national list is about 7 MB. */
const MAX_LIST_BYTES = 48 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 60_000;
const MAX_AGE_MS = 24 * 60 * 60 * 1000;

/** A trusted list whose signature checked out. */
export interface ListInfo {
  readonly territory: string;
  readonly sequence: number;
  readonly issued: string;
  readonly nextUpdate?: string;
  readonly url: string;
  readonly signer: string;
  /** True if the list was read from the cache after a failed download. */
  readonly stale: boolean;
  /** When this copy was downloaded (UTC), if known. */
  readonly fetchedAt?: string;
  /** When its signature was checked (UTC). */
  readonly checkedAt: string;
  /** True if NextUpdate had passed at the check: the list is out of date. */
  readonly expired: boolean;
  /** Pivot LOTLs followed from the built-in keys to this list, if any. */
  readonly viaPivots?: readonly number[];
}

/** How a list's bytes were obtained. */
export interface ListMeta {
  readonly stale?: boolean;
  readonly fetchedAt?: string;
  /** Time of the check; defaults to now. */
  readonly now?: Date;
}

/** A national list as the LOTL points to it. */
export interface Pointer {
  readonly territory: string;
  readonly url: string;
  readonly keys: readonly TrustedKey[];
}

/** One status period of a service. */
interface Period {
  readonly type: string;
  readonly status: string;
  readonly from: Date;
}

/** A trust service from a national list. */
export interface Service {
  readonly provider: string;
  readonly name: string;
  readonly certificates: readonly X509Certificate[];
  /** Key identifiers (hex) the list gives instead of, or besides, certificates. */
  readonly keyIds?: readonly string[];
  readonly periods: readonly Period[];
}

/** Result of the trusted-list check of one time-stamp. */
export interface ListCheck {
  /** "granted": the service was a granted QTST at the stamped time. */
  readonly outcome: 'granted' | 'list-expired' | 'not-granted' | 'not-listed' | 'unavailable';
  readonly lotl?: ListInfo;
  readonly list?: ListInfo;
  readonly provider?: string;
  readonly service?: string;
  readonly status?: string;
  readonly statusSince?: string;
  /** Short reason when the outcome is not "granted". */
  readonly problem?: string;
}

/** A trusted list that could not be used; the message says why. */
export class TrustedListError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TrustedListError';
  }
}

/** All elements below `element` with the given local name. */
function* descendants(element: XmlElement, local: string): Generator<XmlElement> {
  for (const child of element.children) {
    if (child.kind !== 'element') continue;
    if (child.local === local) yield child;
    yield* descendants(child, local);
  }
}

/** Text of a required single TSL child. */
function field(element: XmlElement, local: string): string {
  const found = onlyChild(element, TSL, local);
  if (found === undefined) throw new TrustedListError(`"${local}" is missing`);
  return textOf(found).trim();
}

/** English name from a list of multilingual names, else the first. */
function nameOf(element: XmlElement | undefined): string {
  if (element === undefined) return '';
  const names = childElements(element, TSL, 'Name');
  const english = names.find((n) => n.attributes.some((a) => a.namespace === XML_NAMESPACE && a.local === 'lang' && a.value === 'en'));
  return textOf(english ?? names[0] ?? element).trim();
}

/** Certificates inside an element (ServiceDigitalIdentity, KeyInfo). */
function certificatesIn(element: XmlElement): X509Certificate[] {
  const out: X509Certificate[] = [];
  for (const e of descendants(element, 'X509Certificate')) {
    try {
      out.push(new X509Certificate(Buffer.from(textOf(e).replace(/\s+/gu, ''), 'base64')));
    } catch {
      // An unreadable certificate cannot match anything.
    }
  }
  return out;
}

/** Key identifiers (X509SKI, Base64) inside an element, as hex. */
function keyIdsIn(element: XmlElement): string[] {
  const out: string[] = [];
  for (const e of descendants(element, 'X509SKI')) {
    const hex = Buffer.from(textOf(e).replace(/\s+/gu, ''), 'base64').toString('hex');
    if (hex.length >= 16) out.push(hex);
  }
  return out;
}

/**
 * What: RFC 5280 method-1 key identifier (SHA-1 of the public key bits).
 * Why: Compared with a list's X509SKI; computed here, not taken from the
 *   certificate's own (freely settable) extension.
 * Security/quality: undefined if the key cannot be read.
 */
export function computedKeyId(cert: X509Certificate): string | undefined {
  const bits = subjectPublicKeyBits(new Uint8Array(cert.publicKey.export({ type: 'spki', format: 'der' })));
  return bits === undefined ? undefined : createHash('sha1').update(bits).digest('hex');
}

/** SHA-256 fingerprint of a certificate, lower-case hex. */
function fingerprint(cert: X509Certificate): string {
  return createHash('sha256').update(cert.raw).digest('hex');
}

/** Common name (or the whole subject) for messages. */
function commonName(cert: X509Certificate): string {
  return cert.subject.split('\n').find((l) => l.startsWith('CN='))?.slice(3) ?? cert.subject.replace(/\n/gu, ', ');
}

/** Reads the scheme information shared by all lists. */
function schemeInfo(doc: XmlDocument, url: string, signer: string, meta: ListMeta): { info: ListInfo; scheme: XmlElement } {
  const scheme = onlyChild(doc.root, TSL, 'SchemeInformation');
  if (doc.root.namespace !== TSL || doc.root.local !== 'TrustServiceStatusList' || scheme === undefined) throw new TrustedListError('Not a trusted list');
  const next = onlyChild(scheme, TSL, 'NextUpdate');
  const nextText = next === undefined ? '' : textOf(next).trim();
  return {
    scheme,
    info: {
      territory: field(scheme, 'SchemeTerritory'),
      sequence: Number(field(scheme, 'TSLSequenceNumber')),
      issued: field(scheme, 'ListIssueDateTime'),
      ...(nextText === '' ? {} : { nextUpdate: nextText }),
      url,
      signer,
      stale: meta.stale === true,
      ...(meta.fetchedAt === undefined ? {} : { fetchedAt: meta.fetchedAt }),
      checkedAt: (meta.now ?? new Date()).toISOString(),
      // A list past its NextUpdate may hide a later change of status; it is
      // marked so the result can be weakened (see TrustedLists.check).
      expired: nextText !== '' && !Number.isNaN(Date.parse(nextText)) && Date.parse(nextText) < (meta.now ?? new Date()).getTime(),
    },
  };
}

/** The keys a LOTL announces for itself (its own pointer), by fingerprint. */
function announcedKeys(doc: XmlDocument): X509Certificate[] {
  const scheme = onlyChild(doc.root, TSL, 'SchemeInformation');
  const list = scheme === undefined ? undefined : onlyChild(scheme, TSL, 'PointersToOtherTSL');
  for (const pointer of list === undefined ? [] : childElements(list, TSL, 'OtherTSLPointer')) {
    const location = textOf(onlyChild(pointer, TSL, 'TSLLocation') ?? pointer).trim();
    if (location === LOTL_URL) return certificatesIn(pointer);
  }
  return [];
}

/**
 * What: Lists the pivot LOTLs a LOTL names that are newer than the anchor,
 *   oldest first.
 * Why: When the Commission changes its signing keys, each pivot LOTL is
 *   signed with the previous keys and announces the new ones.
 * Security/quality: Read from the (not yet trusted) LOTL, so only the
 *   fixed Commission address pattern is accepted and the number is capped;
 *   every pivot is then checked before its keys are used.
 */
export function pivotsAfter(bytes: Uint8Array, after: number): Array<{ sequence: number; url: string }> {
  const doc = parseXml(bytes);
  const scheme = onlyChild(doc.root, TSL, 'SchemeInformation');
  const uris = scheme === undefined ? undefined : onlyChild(scheme, TSL, 'SchemeInformationURI');
  const found = new Map<number, string>();
  for (const uri of uris === undefined ? [] : childElements(uris, TSL, 'URI')) {
    const url = textOf(uri).trim();
    const match = PIVOT_URL.exec(url);
    if (match !== null && Number(match[1]) > after) found.set(Number(match[1]), url);
  }
  return [...found].sort((a, b) => a[0] - b[0]).slice(0, MAX_PIVOTS).map(([sequence, url]) => ({ sequence, url }));
}

/**
 * What: Follows pivot LOTLs from the built-in keys to the keys valid now.
 * Why: Lets the tool keep working after a key change without a new
 *   release, as the Commission's procedure intends.
 * Security/quality: Each pivot must be signed with a key of the set valid
 *   before it, and must carry its announced sequence number; only then do
 *   its announced keys become trusted. Any failure ends the walk, and the
 *   caller then reports that the tool needs an update.
 */
export async function followPivots(
  lotl: Uint8Array,
  fetcher: ListFetcher,
  pinned: readonly string[] = LOTL_SIGNER_SHA256,
  after: number = LOTL_ANCHOR_SEQUENCE,
): Promise<{ keys: string[]; pivots: number[] }> {
  let keys = [...pinned];
  const followed: number[] = [];
  for (const pivot of pivotsAfter(lotl, after)) {
    const doc = parseXml(await fetcher(pivot.url));
    const candidates = certificatesIn(doc.root).filter((c) => keys.includes(fingerprint(c)));
    verifySignedXml(doc, candidates.map((c) => ({ publicKey: c.publicKey, label: commonName(c) })));
    const scheme = onlyChild(doc.root, TSL, 'SchemeInformation');
    if (scheme === undefined || Number(field(scheme, 'TSLSequenceNumber')) !== pivot.sequence) throw new TrustedListError(`Pivot ${pivot.sequence} has another sequence number`);
    const announced = announcedKeys(doc).map(fingerprint);
    if (announced.length === 0) throw new TrustedListError(`Pivot ${pivot.sequence} announces no keys`);
    keys = announced;
    followed.push(pivot.sequence);
  }
  return { keys, pivots: followed };
}

/**
 * What: Checks the LOTL and reads the pointers to the national lists.
 * Why: The LOTL is the root of trust for all national lists.
 * Security/quality: Only certificates whose fingerprint is in the Official
 *   Journal list are used as keys, whether they come from the LOTL's own
 *   pointer or from its signature. Pointers are read from the checked tree.
 */
export function readLotl(bytes: Uint8Array, meta: ListMeta = {}, pinned: readonly string[] = LOTL_SIGNER_SHA256, viaPivots: readonly number[] = []): { info: ListInfo; pointers: Pointer[] } {
  const doc = parseXml(bytes);
  const candidates = certificatesIn(doc.root).filter((c) => pinned.includes(fingerprint(c)));
  const signature = childElements(doc.root, DS, 'Signature')[0];
  if (signature !== undefined) candidates.push(...certificatesIn(signature).filter((c) => pinned.includes(fingerprint(c))));
  if (candidates.length === 0) throw new TrustedListError('The LOTL names none of the signing certificates published in the Official Journal; this tool needs an update');
  const signed = verifySignedXml(doc, candidates.map((c) => ({ publicKey: c.publicKey, label: commonName(c) })));
  const read = schemeInfo(doc, LOTL_URL, signed.signer, meta);
  const scheme = read.scheme;
  const info: ListInfo = viaPivots.length === 0 ? read.info : { ...read.info, viaPivots: [...viaPivots] };
  const pointers: Pointer[] = [];
  const list = onlyChild(scheme, TSL, 'PointersToOtherTSL');
  for (const pointer of list === undefined ? [] : childElements(list, TSL, 'OtherTSLPointer')) {
    const location = textOf(onlyChild(pointer, TSL, 'TSLLocation') ?? pointer).trim();
    const mime = [...descendants(pointer, 'MimeType')].map((m) => textOf(m).trim());
    const territory = [...descendants(pointer, 'SchemeTerritory')].map((t) => textOf(t).trim())[0] ?? '';
    if (!mime.includes(TSL_MIME) || !location.startsWith('https://') || territory === '' || location === LOTL_URL) continue;
    const identities = onlyChild(pointer, TSL, 'ServiceDigitalIdentities');
    const keys = (identities === undefined ? [] : certificatesIn(identities)).map((c) => ({ publicKey: c.publicKey, label: commonName(c) }));
    if (keys.length > 0) pointers.push({ territory, url: location, keys });
  }
  return { info, pointers };
}

/**
 * What: Checks a national list and reads its trust services.
 * Why: The services, their type and their status history decide whether a
 *   time-stamp was qualified.
 * Security/quality: Verified only with the keys from the LOTL pointer, and
 *   the territory inside the list must match the pointer.
 */
export function readNationalList(bytes: Uint8Array, pointer: Pointer, meta: ListMeta = {}): { info: ListInfo; services: Service[] } {
  const doc = parseXml(bytes);
  const signed = verifySignedXml(doc, pointer.keys);
  const { info } = schemeInfo(doc, pointer.url, signed.signer, meta);
  if (info.territory !== pointer.territory) throw new TrustedListError(`The list is for ${info.territory}, not ${pointer.territory}`);
  const services: Service[] = [];
  const providers = onlyChild(doc.root, TSL, 'TrustServiceProviderList');
  for (const provider of providers === undefined ? [] : childElements(providers, TSL, 'TrustServiceProvider')) {
    const providerInfo = onlyChild(provider, TSL, 'TSPInformation');
    const providerName = nameOf(providerInfo === undefined ? undefined : onlyChild(providerInfo, TSL, 'TSPName'));
    const list = onlyChild(provider, TSL, 'TSPServices');
    for (const service of list === undefined ? [] : childElements(list, TSL, 'TSPService')) {
      const current = onlyChild(service, TSL, 'ServiceInformation');
      if (current === undefined) continue;
      const identity = onlyChild(current, TSL, 'ServiceDigitalIdentity');
      const periods: Period[] = [];
      // A period with a missing or broken field is skipped, not guessed:
      // it can then never count as "granted".
      const addPeriod = (e: XmlElement): void => {
        try {
          const from = new Date(field(e, 'StatusStartingTime'));
          if (!Number.isNaN(from.getTime())) periods.push({ type: field(e, 'ServiceTypeIdentifier'), status: field(e, 'ServiceStatus'), from });
        } catch {
          // skipped on purpose
        }
      };
      addPeriod(current);
      const history = onlyChild(service, TSL, 'ServiceHistory');
      for (const instance of history === undefined ? [] : childElements(history, TSL, 'ServiceHistoryInstance')) addPeriod(instance);
      periods.sort((a, b) => b.from.getTime() - a.from.getTime());
      services.push({
        provider: providerName,
        name: nameOf(onlyChild(current, TSL, 'ServiceName')),
        certificates: identity === undefined ? [] : certificatesIn(identity),
        keyIds: identity === undefined ? [] : keyIdsIn(identity),
        periods,
      });
    }
  }
  return { info, services };
}

/**
 * What: Tells whether a listed certificate stands for a certificate of the
 *   time-stamp chain.
 * Why: Lists name a time-stamping unit or the CA that issues them; a
 *   renewed certificate keeps subject and key.
 * Security/quality: Exact bytes, or same subject and same public key.
 */
function sameIdentity(listed: X509Certificate, cert: X509Certificate): boolean {
  if (listed.raw.equals(cert.raw)) return true;
  if (listed.subject !== cert.subject) return false;
  const a = listed.publicKey.export({ type: 'spki', format: 'der' });
  const b = cert.publicKey.export({ type: 'spki', format: 'der' });
  return a.equals(b);
}

/**
 * What: Finds the status of the time-stamp's service at the stamped time.
 * Why: A service may have been granted later or withdrawn earlier; only the
 *   status valid at the stamped time counts.
 * Security/quality: The period with the latest start not after `at`
 *   decides; its type must be QTST and its status "granted".
 */
export function statusAt(services: readonly Service[], chain: readonly X509Certificate[], at: Date): Pick<ListCheck, 'outcome' | 'provider' | 'service' | 'status' | 'statusSince' | 'problem'> {
  const chainKeyIds = chain.map(computedKeyId).filter((k): k is string => k !== undefined);
  const matches = services.filter(
    (s) => s.certificates.some((listed) => chain.some((cert) => sameIdentity(listed, cert))) || (s.keyIds ?? []).some((k) => chainKeyIds.includes(k)),
  );
  if (matches.length === 0) return { outcome: 'not-listed', problem: 'The time-stamp service is not in the trusted list' };
  let best: Pick<ListCheck, 'outcome' | 'provider' | 'service' | 'status' | 'statusSince' | 'problem'> | undefined;
  for (const service of matches) {
    const period = service.periods.find((p) => p.from.getTime() <= at.getTime());
    if (period === undefined) continue;
    const found = { provider: service.provider, service: service.name, status: period.status, statusSince: period.from.toISOString() };
    if (period.type === QTST && period.status === GRANTED) return { outcome: 'granted', ...found };
    best ??= { outcome: 'not-granted', ...found, problem: 'The service was not a granted qualified time-stamp service at the stamped time' };
  }
  return best ?? { outcome: 'not-granted', problem: 'The service was not listed yet at the stamped time' };
}

/**
 * What: Picks the countries whose lists to search, from the certificates.
 * Why: A provider is supervised in its own country; loading all thirty
 *   lists for one stamp would be slow and wasteful.
 * Security/quality: Uses the country fields of the signer and its issuers;
 *   "GR" and "GB" map to the codes the EU lists use ("EL", "UK").
 */
export function countriesOf(chain: readonly X509Certificate[]): string[] {
  const out: string[] = [];
  for (const cert of chain) {
    for (const name of [cert.subject, cert.issuer]) {
      const c = /^C=([A-Z]{2})$/mu.exec(name)?.[1];
      const code = c === 'GR' ? 'EL' : c === 'GB' ? 'UK' : c;
      if (code !== undefined && !out.includes(code)) out.push(code);
    }
  }
  return out;
}

/** Fetches a list; returns its bytes. */
export type ListFetcher = (url: string) => Promise<Uint8Array>;

/** Pauses between download attempts (connection errors only). */
const RETRY_PAUSES_MS = [2000, 5000];

/**
 * What: Downloads one list, trying again after a connection error.
 * Why: Kept apart so tests can replace the network. Some national list
 *   servers reset connections now and then; a second try usually works.
 * Security/quality: HTTPS only (also after redirects), time limit, size
 *   limit while reading. HTTP errors are not retried. At most three tries.
 */
export const fetchList: ListFetcher = async (url) => {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await fetchOnce(url);
    } catch (error) {
      const pause = RETRY_PAUSES_MS[attempt];
      if (error instanceof TrustedListError || pause === undefined) throw error;
      await new Promise((resolve) => setTimeout(resolve, pause));
    }
  }
};

/** One download attempt (see fetchList). */
async function fetchOnce(url: string): Promise<Uint8Array> {
  const response = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS), redirect: 'follow' });
  if (!response.url.startsWith('https://')) throw new TrustedListError('Redirected away from HTTPS');
  if (!response.ok || response.body === null) throw new TrustedListError(`HTTP ${response.status}`);
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > MAX_LIST_BYTES) throw new TrustedListError('List too large');
    chunks.push(chunk);
  }
  return new Uint8Array(Buffer.concat(chunks));
}

/** Cache file name for a list. */
function cacheName(key: string): string {
  return `trusted-list-${key.replace(/[^A-Za-z0-9-]/gu, '_')}.xml`;
}

/**
 * What: Returns a list's bytes from the cache (if younger than a day) or
 *   from the network, falling back to an older cache.
 * Why: Lists change at most a few times a month; a day's cache keeps runs
 *   fast and the list servers unbothered.
 * Security/quality: Cache files are only a speed-up: whatever is read is
 *   checked again by the caller. Writes are atomic (temporary file, then
 *   rename).
 */
async function cachedList(key: string, url: string, folder: string, fetcher: ListFetcher, now: Date): Promise<{ bytes: Uint8Array; stale: boolean; fetchedAt: string; now: Date }> {
  const path = join(folder, cacheName(key));
  const metaPath = `${path}.json`;
  let cached: { bytes: Uint8Array; fetchedAt: number } | undefined;
  try {
    const meta = JSON.parse(await readFile(metaPath, 'utf8')) as { fetchedAt?: string; url?: string };
    if (meta.url === url && typeof meta.fetchedAt === 'string') cached = { bytes: new Uint8Array(await readFile(path)), fetchedAt: Date.parse(meta.fetchedAt) };
  } catch {
    cached = undefined;
  }
  if (cached !== undefined && now.getTime() - cached.fetchedAt < MAX_AGE_MS) return { bytes: cached.bytes, stale: false, fetchedAt: new Date(cached.fetchedAt).toISOString(), now };
  try {
    const bytes = await fetcher(url);
    await mkdir(folder, { recursive: true });
    await writeFile(`${path}.tmp`, bytes, { mode: 0o644 });
    await rename(`${path}.tmp`, path);
    await writeFile(metaPath, JSON.stringify({ url, fetchedAt: now.toISOString() }), { mode: 0o644 });
    return { bytes, stale: false, fetchedAt: now.toISOString(), now };
  } catch (error) {
    if (cached !== undefined) return { bytes: cached.bytes, stale: true, fetchedAt: new Date(cached.fetchedAt).toISOString(), now };
    throw error;
  }
}

/** Options for the trusted lists of one run. */
export interface CheckerOptions {
  readonly folder?: string;
  readonly fetcher?: ListFetcher;
  readonly now?: () => Date;
  readonly pinned?: readonly string[];
  /** Sequence of the pivot that announced `pinned` (tests). */
  readonly anchorSequence?: number;
}

/** The trusted lists of one run. */
export interface TrustedLists {
  /**
   * Certificates of every qualified time-stamp service (any status) in the
   * lists of the chain's countries, for building the chain of a qualified
   * time-stamp whose root the computer does not know. Empty on any problem;
   * `problem` then says why.
   */
  anchors(chain: readonly X509Certificate[]): Promise<{ certificates: X509Certificate[]; problem?: string }>;
  /** Status of the time-stamp's service at the stamped time. */
  check(chain: readonly X509Certificate[], at: Date): Promise<ListCheck>;
}

/** National lists searched for one chain, or why one could not be read. */
type Loaded = { country: string; info: ListInfo; services: Service[] } | { country: string; problem: string };

/**
 * What: Makes the trusted lists of one run: loaded on first use, then kept.
 * Why: A run may stamp many captures with the same authority; chain
 *   building and the status check share the same lists.
 * Security/quality: Errors become an "unavailable" outcome or an empty
 *   anchor set with a reason; they never stop the run or turn into a
 *   "granted". A failed load is tried again at the next use.
 */
export function trustedLists(options: CheckerOptions = {}): TrustedLists {
  const folder = options.folder ?? join(cacheFolder(), 'trusted-lists');
  const fetcher = options.fetcher ?? fetchList;
  const now = options.now ?? (() => new Date());
  let lotl: Promise<{ info: ListInfo; pointers: Pointer[] }> | undefined;
  const national = new Map<string, Promise<{ info: ListInfo; services: Service[] }>>();

  const load = async (chain: readonly X509Certificate[]): Promise<{ root: { info: ListInfo; pointers: Pointer[] }; lists: Loaded[] } | { problem: string }> => {
    let root: { info: ListInfo; pointers: Pointer[] };
    try {
      lotl ??= cachedList('EU', LOTL_URL, folder, fetcher, now()).then(async (c) => {
        try {
          return readLotl(c.bytes, c, options.pinned);
        } catch (error) {
          // The built-in keys do not fit: try the Commission's pivot LOTLs.
          if (!(error instanceof TrustedListError) && !(error instanceof Error && /trusted key/u.test(error.message))) throw error;
          let walk: { keys: string[]; pivots: number[] };
          try {
            walk = await followPivots(c.bytes, fetcher, options.pinned, options.anchorSequence);
          } catch {
            throw error;
          }
          if (walk.pivots.length === 0) throw error;
          return readLotl(c.bytes, c, walk.keys, walk.pivots);
        }
      });
      root = await lotl;
    } catch (error) {
      lotl = undefined;
      return { problem: `EU list of trusted lists: ${(error as Error).message}` };
    }
    const lists: Loaded[] = [];
    for (const country of countriesOf(chain)) {
      const pointer = root.pointers.find((p) => p.territory === country);
      if (pointer === undefined) continue;
      try {
        let pending = national.get(country);
        if (pending === undefined) {
          pending = cachedList(country, pointer.url, folder, fetcher, now()).then((c) => readNationalList(c.bytes, pointer, c));
          national.set(country, pending);
        }
        lists.push({ country, ...(await pending) });
      } catch (error) {
        national.delete(country);
        lists.push({ country, problem: `Trusted list ${country}: ${(error as Error).message}` });
      }
    }
    return { root, lists };
  };

  return {
    async anchors(chain) {
      const loaded = await load(chain);
      if ('problem' in loaded) return { certificates: [], problem: loaded.problem };
      const certificates = loaded.lists.flatMap((l) => ('services' in l ? l.services.filter((s) => s.periods.some((p) => p.type === QTST)).flatMap((s) => s.certificates) : []));
      const problems = loaded.lists.flatMap((l) => ('problem' in l ? [l.problem] : []));
      if (certificates.length > 0) return { certificates };
      return { certificates, problem: problems[0] ?? 'No EU trusted list for the country of the time-stamp authority' };
    },
    async check(chain, at) {
      const loaded = await load(chain);
      if ('problem' in loaded) return { outcome: 'unavailable', problem: loaded.problem };
      if (loaded.lists.length === 0) return { outcome: 'not-listed', lotl: loaded.root.info, problem: 'No EU trusted list for the country of the time-stamp authority' };
      let fallback: ListCheck | undefined;
      for (const list of loaded.lists) {
        if ('problem' in list) {
          fallback ??= { outcome: 'unavailable', lotl: loaded.root.info, problem: list.problem };
          continue;
        }
        const result = statusAt(list.services, chain, at);
        if (result.outcome === 'granted') {
          // A granted status from an out-of-date list is not good enough
          // for "verified": a withdrawal may not be in this copy yet.
          if (loaded.root.info.expired || list.info.expired) {
            return { ...result, outcome: 'list-expired', lotl: loaded.root.info, list: list.info, problem: 'The trusted list was past its NextUpdate date when checked' };
          }
          return { ...result, lotl: loaded.root.info, list: list.info };
        }
        if (fallback === undefined || fallback.outcome !== 'not-granted') fallback = { ...result, lotl: loaded.root.info, list: list.info };
      }
      return fallback ?? { outcome: 'not-listed', lotl: loaded.root.info };
    },
  };
}
