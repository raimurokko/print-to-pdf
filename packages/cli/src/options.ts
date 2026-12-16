/**
 * What: Reads the command-line options.
 * Why: Kept apart from the run so option handling can be tested without a
 *   browser.
 * Security/quality: Uses Node's strict option parser: unknown options are an
 *   error instead of being ignored. The time limit is range-checked.
 */
import { isIP } from 'node:net';
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { CUSTODY_ACTIONS, PERFORMER_ROLES, type PerformerRole, localeFromTag, parseRating, type CustodyAction, parseTag, parseTlp, parseTopic, uniqueTags, uniqueTopics, type Locale, type Rating, type TlpLabel, type Topic, levelProfile, parseProtectionLevel, type ProtectionLevel } from '@print-to-pdf/core';
import { DEFAULT_TIME_SOURCE, parseTimeSource } from './timesync.ts';
import { parseSecretRef, type AuthKind, type AuthSpec, type SecretRef } from './secrets.ts';
import { DEVICE_PASSPHRASE_ENV } from './device.ts';
import { DEVICE_KINDS, isDeviceId, REVOKE_REASONS, type DeviceKind, type RevokeReason } from '@print-to-pdf/core';
import type { Authority } from './timestamp.ts';
import { parseProxy, PROXY_ENV, type Proxy } from './netpath.ts';

/** Parsed options of one run. */
export interface CliOptions {
  readonly input?: string;
  readonly timeoutSeconds: number;
  readonly locale: Locale;
  readonly chromePath?: string;
  /** Absolute output folder. */
  readonly outDir: string;
  /** Block adverts and trackers with filter lists (default true). */
  readonly adblock: boolean;
  /** TLP label for all captures of the run (default TLP:CLEAR). */
  readonly tlp: TlpLabel;
  /** Admiralty Code rating given by the user, if any. */
  readonly rating?: Rating;
  /** Topics from named schemes for all captures of the run. */
  readonly topics: readonly Topic[];
  /** Free tags for all captures of the run. */
  readonly tags: readonly string[];
  /** Pseudonym of the person capturing (goes into the capture). */
  readonly collector?: string;
  /** Virtual identity used (goes into the capture). */
  readonly persona?: string;
  /** Write the sealed private record next to each capture folder. */
  readonly privateRecord: boolean;
  /** Real name and IP address, only for the private record. */
  readonly collectorName?: string;
  readonly collectorIp?: string;
  /** How to reach the PDF/A validator (default "auto"). */
  readonly pdfaCheck: PdfaCheck;
  /** Time source code or host name; undefined means "computer clock only". */
  readonly timeSource?: string;
  /** Get an RFC 3161 time-stamp for each manifest (default true). */
  readonly timestamp: boolean;
  /** Authority chosen by the user instead of the built-in ones. */
  readonly tsa?: Authority;
  /** Check qualified time-stamps against the EU trusted lists (default true). */
  readonly trustedList: boolean;
  /** Record redirects, server address, headers, TLS and DNS (default true). */
  readonly networkEvidence: boolean;
  /** Fetch tdmrep.json and robots.txt of the page's server (default true). */
  readonly tdmCheck: boolean;
  /** SOCKS5 proxy for every request of the run (browser and tool alike). */
  readonly proxy?: Proxy;
  /** With a proxy: still ask the time server, directly (UDP cannot pass the proxy). */
  readonly directTimeSync: boolean;
  /** Stamp with every authority in the list, not only the first that answers. */
  readonly timestampAll: boolean;
  /** Protection level; sets defaults and names protections still missing. */
  readonly profile: ProtectionLevel;
  /** Save into a folder kept in step by a cloud service even where the level refuses it. */
  readonly allowSyncedFolder: boolean;
  /** Fingerprint an encrypted case must have (given on another channel). */
  readonly caseFingerprint?: string;
  /** Replace this device's pin of the case with the fingerprint given. */
  readonly replacePin: boolean;
  /** case sign: give a case made before signatures its first signing key. */
  readonly addSigningKey: boolean;
  /** case destroy: destroy even when the signature cannot be trusted. */
  readonly forceUnsigned: boolean;
  /** Where the key for signing WACZ files is kept (never the key itself). */
  readonly waczKey?: SecretRef;
  /** Save article text (Markdown), page facts and identifiers (default true). */
  readonly article: boolean;
  /** Save the page as MHTML (default true). */
  readonly mhtml: boolean;
  /** Save a screenshot of the whole page (default true). */
  readonly screenshot: boolean;
  /** Save a web archive (WACZ) of everything loaded (default true). */
  readonly wacz: boolean;
  /** Keep each capture as a folder (default) or pack it into one ZIP. */
  readonly bundle: 'folder' | 'zip';
  /** Write one JSON object per event to standard output (NDJSON). */
  readonly json: boolean;
  /**
   * "index": rebuild index.jsonl of the output folder; "validate": check
   * saved capture folders again; "save" (default): save pages.
   */
  readonly command: 'save' | 'index' | 'validate' | 'custody' | 'wacz-key' | 'case' | 'search' | 'device';
  /** For "device": what to do, and for export the target file. */
  readonly deviceCommand?: { readonly sub: 'init' | 'show' | 'export'; readonly file?: string };
  /** Reference to the passphrase of the device key (never the passphrase). */
  readonly devicePassphrase?: SecretRef;
  /** Write without the device key on purpose (lines name no device). */
  readonly noDevice?: true;
  /** For "search": the search input, where to search and how many hits to show. */
  readonly search?: { readonly query: string; readonly paths: readonly string[]; readonly limit: number };
  /** For "case": what to do, with which case or proof and further names. */
  readonly caseCommand?: {
    readonly sub: CaseSub;
    readonly target: string;
    readonly args: readonly string[];
    /** Reference to the signing passphrase of a plain case (never the passphrase). */
    readonly signingPassphrase?: SecretRef;
    /** For "case device": register (with the record file) or revoke (with the identifier). */
    readonly device?: { readonly action: 'add'; readonly file: string; readonly kinds: readonly DeviceKind[]; readonly label?: string } | { readonly action: 'revoke'; readonly deviceId: string; readonly reason: RevokeReason };
    readonly title?: string;
    readonly note?: string;
    readonly actor?: string;
    /** Part the actor plays (investigator, examiner, custodian, recipient). */
    readonly performerRole?: PerformerRole;
    /** For add into an unencrypted case: take the private record along (--private-record). */
    readonly withPrivateRecord?: boolean;
    readonly event?: number;
    /** For hand-over: the recipient (--to); place in words (--location). */
    readonly to?: string;
    readonly location?: string;
    /** For role: take the role back instead of assigning it. */
    readonly revoke?: boolean;
    /** For encrypt: encrypt although the case has device findings (their number goes into the seal). */
    readonly despiteDeviceFindings?: boolean;
    /** For encrypt: recipients (strings or files holding them), passphrase reference, k of n. */
    readonly recipients?: readonly string[];
    readonly passphrase?: SecretRef;
    /** For rekey: passphrase of the new case. */
    readonly newPassphrase?: SecretRef;
    /** For destroy: the case identifier, repeated by the user. */
    readonly confirm?: string;
    readonly shares?: { readonly k: number; readonly holders: readonly string[]; readonly variant: 'A' | 'B'; readonly plainCount?: number; readonly plainOut?: string };
    /** For keygen: kind of key; for open: secret key files. */
    readonly kind?: 'pq' | 'mce' | 'pq+mce';
    readonly keyFiles?: readonly string[];
    /** For open: identity references, plain share files, identity files for the age program. */
    readonly identities?: readonly SecretRef[];
    readonly shareFiles?: readonly string[];
    readonly ageIdentityFiles?: readonly string[];
    /** For selectors: list, add or remove. */
    readonly selectorAction?: 'list' | 'add' | 'remove';
    /** For report: where to write the PDF (default: into the case folder). */
    readonly reportOut?: string;
  };
  /** Save straight into this case folder and record each capture in its log. */
  readonly caseDir?: string;
  /** For "custody": the event to add, or what else to do with the chain. */
  readonly custody?: {
    readonly mode: 'add' | 'list' | 'stamp-missing';
    readonly action?: CustodyAction;
    readonly target?: string;
    readonly actor?: string;
    readonly performerRole?: PerformerRole;
    readonly note?: string;
    readonly location?: string;
    /** For "received": the hand-over's event number (--event). */
    readonly answers?: number;
    readonly resultFile?: string;
    readonly resultCapture?: string;
    /** Write a receipt file for the new event. */
    readonly receipt?: string;
  };
  /** Role of the collector when saving (--role), recorded with --case. */
  readonly performerRole?: PerformerRole;
  readonly help: boolean;
  readonly version: boolean;
}

/**
 * What: Reads --role for custody and case events.
 * Why: The role is one of four fixed words (see PERFORMER_ROLES), so other
 *   programs can take it over without guessing.
 * Security/quality: Anything else stops the run here, before a hashed line
 *   is written; upper case is accepted and stored in lower case.
 */
function roleOf(value: string | undefined, option: 'action' | 'case' | 'collector'): PerformerRole | undefined {
  if (value === undefined) return undefined;
  const role = value.trim().toLowerCase();
  if (!(PERFORMER_ROLES as readonly string[]).includes(role)) throw new OptionError(option);
  return role as PerformerRole;
}

/** Ways to reach veraPDF; "off" skips the check. */
export type PdfaCheck = 'auto' | 'local' | 'docker' | 'podman' | 'off';
const PDFA_CHECKS: readonly PdfaCheck[] = ['auto', 'local', 'docker', 'podman', 'off'];

/** A value given for an option that is not allowed; `option` names it. */
export type OptionName = 'tlp' | 'rating' | 'pdfa-check' | 'time-server' | 'tsa' | 'tsa-auth' | 'bundle' | 'topic' | 'tag' | 'collector' | 'action' | 'wacz-key' | 'profile' | 'case' | 'search' | 'proxy' | 'device';

/** Sub-commands of "case". */
export type CaseSub = 'init' | 'add' | 'remove' | 'note' | 'check' | 'prove' | 'verify-proof' | 'encrypt' | 'open' | 'keygen' | 'reseal' | 'rekey' | 'destroy' | 'sign' | 'selectors' | 'report' | 'hand-over' | 'receive' | 'role' | 'device' | 'migrate';
const CASE_SUBS: readonly CaseSub[] = ['init', 'add', 'remove', 'note', 'check', 'prove', 'verify-proof', 'encrypt', 'open', 'keygen', 'reseal', 'rekey', 'destroy', 'sign', 'selectors', 'report', 'hand-over', 'receive', 'role', 'device', 'migrate'];

/** Environment variable for the collector's pseudonym. */
export const COLLECTOR_ENV = 'PRINT_TO_PDF_COLLECTOR';

/**
 * What: Reads the collector options.
 * Why: Pseudonym and persona go into the shared capture; real name and IP
 *   only into the private record, so they need --private-record.
 * Security/quality: Free text limited to 100 characters without control
 *   characters; an IP must parse as an IP; real name or IP without
 *   --private-record is refused, so they are never silently dropped or
 *   written somewhere unexpected.
 */
function collectorOptions(
  values: { readonly collector?: string; readonly persona?: string; readonly 'private-record'?: boolean; readonly 'collector-name'?: string; readonly 'collector-ip'?: string },
  env: NodeJS.ProcessEnv,
): Pick<CliOptions, 'collector' | 'persona' | 'privateRecord' | 'collectorName' | 'collectorIp'> {
  const text = (value: string | undefined): string | undefined => {
    if (value === undefined) return undefined;
    const t = value.trim();
    if (t === '' ) return undefined;
    if (t.length > 100 || /\p{Cc}/u.test(t)) throw new OptionError('collector');
    return t;
  };
  const privateRecord = values['private-record'] === true;
  const collectorName = text(values['collector-name']);
  const ip = values['collector-ip']?.trim();
  if (ip !== undefined && isIP(ip) === 0) throw new OptionError('collector');
  if (!privateRecord && (collectorName !== undefined || ip !== undefined)) throw new OptionError('collector');
  const collector = text(values.collector ?? env[COLLECTOR_ENV]);
  const persona = text(values.persona);
  return {
    privateRecord,
    ...(collector === undefined ? {} : { collector }),
    ...(persona === undefined ? {} : { persona }),
    ...(collectorName === undefined ? {} : { collectorName }),
    ...(ip === undefined ? {} : { collectorIp: ip }),
  };
}
export class OptionError extends Error {
  readonly option: OptionName;
  constructor(option: OptionName) {
    super(option);
    this.name = 'OptionError';
    this.option = option;
  }
}

/** Environment variable that sets the output folder. */
export const OUT_DIR_ENV = 'PRINT_TO_PDF_OUT';

/** Environment variable for the default protection level. */
export const PROFILE_ENV = 'PRINT_TO_PDF_PROFILE';

/**
 * What: Turns a folder given by the user into an absolute path; "~" at the
 *   start means the home folder.
 * Why: Shells do not expand "~" inside quotes or environment variables.
 * Security/quality: Relative paths are resolved against the current folder,
 *   so the result is always absolute and unambiguous.
 */
export function resolveOutDir(value: string, cwd: string, home = homedir()): string {
  const expanded = value === '~' ? home : value.startsWith('~/') ? join(home, value.slice(2)) : value;
  return isAbsolute(expanded) ? resolve(expanded) : resolve(cwd, expanded);
}

/**
 * What: Checks the address of a time-stamp authority given by the user.
 * Why: Lets users choose a qualified (eIDAS) authority of their own.
 * Security/quality: Only http and https without user name or password are
 *   allowed, so no credentials end up in commands or logs. Whether the
 *   authority is really qualified is the user's statement; it is recorded as
 *   such.
 */
export function parseAuthority(value: string, qualified: boolean): Authority | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username !== '' || url.password !== '') return undefined;
  return { name: url.host, url: url.href, qualified };
}

/** Ways to log in to a time-stamp authority. */
const AUTH_KINDS: readonly AuthKind[] = ['basic', 'bearer', 'p12'];

/**
 * What: Checks the log-in options for the user's own time-stamp authority.
 * Why: The parts only make sense together: "basic" needs a secret (and a
 *   user name, unless the keychain entry has one), "bearer" a token,
 *   "p12" a certificate file and its passphrase.
 * Security/quality: Log-in is only allowed over https, so a password or
 *   token never crosses the network in clear text. Only references to the
 *   secret are accepted; parts without "--tsa-auth" are an error rather
 *   than being ignored.
 */
export function parseAuthSpec(
  tsa: Authority | undefined,
  values: { readonly kind?: string; readonly user?: string; readonly secret?: string; readonly cert?: string },
  cwd: string,
): AuthSpec | undefined {
  if (values.kind === undefined) {
    if (values.user !== undefined || values.secret !== undefined || values.cert !== undefined) throw new OptionError('tsa-auth');
    return undefined;
  }
  const kind = values.kind.toLowerCase() as AuthKind;
  if (tsa === undefined || !tsa.url.startsWith('https:') || !AUTH_KINDS.includes(kind)) throw new OptionError('tsa-auth');
  const secret = values.secret === undefined ? undefined : parseSecretRef(values.secret);
  if (secret === undefined) throw new OptionError('tsa-auth');
  if (kind === 'p12') {
    if (values.cert === undefined || values.cert.trim() === '' || values.user !== undefined) throw new OptionError('tsa-auth');
    return { kind, secret, certPath: resolveOutDir(values.cert.trim(), cwd) };
  }
  if (values.cert !== undefined) throw new OptionError('tsa-auth');
  if (kind === 'bearer') {
    if (values.user !== undefined) throw new OptionError('tsa-auth');
    return { kind, secret };
  }
  // The keychain and the Windows Credential Manager store a user name with
  // the secret; other sources need --tsa-user.
  if (values.user === undefined && secret.source !== 'keychain' && secret.source !== 'wincred') throw new OptionError('tsa-auth');
  return values.user === undefined ? { kind, secret } : { kind, secret, user: values.user };
}

/**
 * What: Parses argv (without node and script path) and the environment.
 * Why: The language comes from --lang, else from LC_ALL, LC_MESSAGES or LANG,
 *   as usual on the command line. The output folder comes from --out, else
 *   from PRINT_TO_PDF_OUT, else it is ~/Downloads.
 * Security/quality: Throws a RangeError for a bad time limit and a TypeError
 *   from the parser for unknown options; the caller prints usage help.
 */
export function readOptions(argv: readonly string[], env: NodeJS.ProcessEnv, cwd = process.cwd()): CliOptions {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    strict: true,
    options: {
      timeout: { type: 'string' },
      lang: { type: 'string' },
      chrome: { type: 'string' },
      out: { type: 'string', short: 'o' },
      'no-adblock': { type: 'boolean', default: false },
      tlp: { type: 'string' },
      rating: { type: 'string' },
      'pdfa-check': { type: 'string' },
      'time-server': { type: 'string' },
      'no-time-sync': { type: 'boolean', default: false },
      'no-timestamp': { type: 'boolean', default: false },
      'no-article': { type: 'boolean', default: false },
      'no-mhtml': { type: 'boolean', default: false },
      'no-screenshot': { type: 'boolean', default: false },
      'no-wacz': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      bundle: { type: 'string' },
      tsa: { type: 'string' },
      'tsa-qualified': { type: 'boolean', default: false },
      'tsa-auth': { type: 'string' },
      'tsa-user': { type: 'string' },
      'tsa-secret': { type: 'string' },
      'tsa-cert': { type: 'string' },
      'no-trusted-list': { type: 'boolean', default: false },
      'no-network-evidence': { type: 'boolean', default: false },
      'no-tdm-check': { type: 'boolean', default: false },
      proxy: { type: 'string' },
      'direct-time-sync': { type: 'boolean', default: false },
      'timestamp-all': { type: 'boolean' },
      'no-timestamp-all': { type: 'boolean' },
      profile: { type: 'string' },
      'allow-synced-folder': { type: 'boolean', default: false },
      'case-fingerprint': { type: 'string' },
      'replace-pin': { type: 'boolean', default: false },
      'add-signing-key': { type: 'boolean', default: false },
      'force-unsigned': { type: 'boolean', default: false },
      'device-passphrase': { type: 'string' },
      'signing-passphrase': { type: 'string' },
      'device-kind': { type: 'string' },
      label: { type: 'string' },
      reason: { type: 'string' },
      'no-device': { type: 'boolean', default: false },
      case: { type: 'string' },
      recipient: { type: 'string', multiple: true },
      holder: { type: 'string', multiple: true },
      shares: { type: 'string' },
      variant: { type: 'string' },
      identity: { type: 'string', multiple: true },
      passphrase: { type: 'string' },
      share: { type: 'string', multiple: true },
      'age-identity': { type: 'string', multiple: true },
      'key-file': { type: 'string', multiple: true },
      'new-passphrase': { type: 'string' },
      confirm: { type: 'string' },
      kind: { type: 'string' },
      'plain-shares': { type: 'string' },
      'shares-out': { type: 'string' },
      title: { type: 'string' },
      event: { type: 'string' },
      'wacz-key': { type: 'string' },
      topic: { type: 'string', multiple: true },
      collector: { type: 'string' },
      persona: { type: 'string' },
      'private-record': { type: 'boolean', default: false },
      'collector-name': { type: 'string' },
      'collector-ip': { type: 'string' },
      action: { type: 'string' },
      to: { type: 'string' },
      location: { type: 'string' },
      'result-file': { type: 'string' },
      'result-capture': { type: 'string' },
      receipt: { type: 'string' },
      list: { type: 'boolean', default: false },
      'stamp-missing': { type: 'boolean', default: false },
      revoke: { type: 'boolean', default: false },
      'despite-device-findings': { type: 'boolean', default: false },
      actor: { type: 'string' },
      role: { type: 'string' },
      note: { type: 'string' },
      tag: { type: 'string', multiple: true },
      limit: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
      version: { type: 'boolean', short: 'v', default: false },
    },
  });
  const locale = localeFromTag(values.lang ?? env['LC_ALL'] ?? env['LC_MESSAGES'] ?? env['LANG']);
  const timeoutSeconds = values.timeout === undefined ? 60 : Number(values.timeout);
  if (!Number.isFinite(timeoutSeconds) || timeoutSeconds < 5 || timeoutSeconds > 600) {
    throw new RangeError('timeout');
  }
  const tlp = values.tlp === undefined ? 'TLP:CLEAR' : parseTlp(values.tlp);
  if (tlp === undefined) throw new OptionError('tlp');
  const rating = values.rating === undefined ? undefined : parseRating(values.rating);
  if (values.rating !== undefined && rating === undefined) throw new OptionError('rating');
  const pdfaCheck = (values['pdfa-check'] ?? 'auto').toLowerCase() as PdfaCheck;
  if (!PDFA_CHECKS.includes(pdfaCheck)) throw new OptionError('pdfa-check');
  const timeSource = parseTimeSource(values['time-server'] ?? DEFAULT_TIME_SOURCE);
  if (timeSource === undefined) throw new OptionError('time-server');
  const plainTsa = values.tsa === undefined ? undefined : parseAuthority(values.tsa, values['tsa-qualified'] === true);
  if (values.tsa !== undefined && plainTsa === undefined) throw new OptionError('tsa');
  const auth = parseAuthSpec(
    plainTsa,
    {
      ...(values['tsa-auth'] === undefined ? {} : { kind: values['tsa-auth'] }),
      ...(values['tsa-user'] === undefined ? {} : { user: values['tsa-user'] }),
      ...(values['tsa-secret'] === undefined ? {} : { secret: values['tsa-secret'] }),
      ...(values['tsa-cert'] === undefined ? {} : { cert: values['tsa-cert'] }),
    },
    cwd,
  );
  const tsa = plainTsa === undefined || auth === undefined ? plainTsa : { ...plainTsa, auth };
  // Topics and tags: each value is checked; a wrong one stops the run
  // rather than saving captures with a silently dropped label.
  const topics: Topic[] = [];
  for (const value of values.topic ?? []) {
    const topic = parseTopic(value);
    if (topic === undefined) throw new OptionError('topic');
    topics.push(topic);
  }
  const tags: string[] = [];
  for (const value of values.tag ?? []) {
    const tag = parseTag(value);
    if (tag === undefined) throw new OptionError('tag');
    tags.push(tag);
  }
  const bundle = (values.bundle ?? 'folder').toLowerCase() as 'folder' | 'zip';
  if (bundle !== 'folder' && bundle !== 'zip') throw new OptionError('bundle');
  const command =
    positionals[0] === 'index'
      ? 'index'
      : positionals[0] === 'validate'
        ? 'validate'
        : positionals[0] === 'custody'
          ? 'custody'
          : positionals[0] === 'wacz-key'
            ? 'wacz-key'
            : positionals[0] === 'case'
              ? 'case'
              : positionals[0] === 'search'
                ? 'search'
                : positionals[0] === 'device'
                  ? 'device'
                  : 'save';
  // "device init|show|export <file>": the device key of this computer.
  // The passphrase is named by reference only (keychain or environment);
  // it may also come from PRINT_TO_PDF_DEVICE_PASSPHRASE.
  let deviceCommand: CliOptions['deviceCommand'];
  if (command === 'device') {
    const sub = positionals[1];
    if (sub !== 'init' && sub !== 'show' && sub !== 'export') throw new OptionError('device');
    if (sub === 'export' && (positionals[2] === undefined || positionals[2].trim() === '')) throw new OptionError('device');
    if (positionals.length > (sub === 'export' ? 3 : 2)) throw new OptionError('device');
    deviceCommand = { sub, ...(sub === 'export' ? { file: resolveOutDir(positionals[2] as string, cwd) } : {}) };
  }
  const passValue = values['device-passphrase'] ?? env[DEVICE_PASSPHRASE_ENV];
  const devicePassphrase = passValue === undefined || passValue.trim() === '' ? undefined : parseSecretRef(passValue.trim());
  if (passValue !== undefined && passValue.trim() !== '' && devicePassphrase === undefined) throw new OptionError('device');
  if (values['no-device'] === true && values['device-passphrase'] !== undefined) throw new OptionError('device');
  if (command === 'device' && values['no-device'] === true) throw new OptionError('device');
  // "case <sub> <case or proof> [names …]": each part is checked; a wrong
  // one stops the command instead of acting on the wrong folder.
  let caseCommand: CliOptions['caseCommand'];
  if (command === 'case') {
    const sub = positionals[1] as CaseSub | undefined;
    const target = positionals[2];
    if (sub === undefined || !CASE_SUBS.includes(sub) || target === undefined || target.trim() === '') throw new OptionError('case');
    const args = positionals.slice(3);
    if ((sub === 'add' || sub === 'remove' || sub === 'prove' || sub === 'encrypt' || sub === 'open' || sub === 'rekey') && args.length === 0) throw new OptionError('case');
    // Secrets are named by reference only; a pasted key or passphrase is
    // refused instead of being echoed back.
    const ref = (v: string): SecretRef => {
      const r = parseSecretRef(v);
      if (r === undefined) throw new OptionError('case');
      return r;
    };
    const passphrase = values.passphrase === undefined ? undefined : ref(values.passphrase);
    const identities = (values.identity ?? []).map(ref);
    const variant = (values.variant ?? 'A').toUpperCase();
    const k = values.shares === undefined ? undefined : Number(values.shares);
    if (variant !== 'A' && variant !== 'B') throw new OptionError('case');
    const plainCount = values['plain-shares'] === undefined ? undefined : Number(values['plain-shares']);
    if (plainCount !== undefined && (!Number.isInteger(plainCount) || plainCount < 1 || plainCount > 255 || values['shares-out'] === undefined)) throw new OptionError('case');
    if (k !== undefined && (!Number.isInteger(k) || k < 2 || (values.holder ?? []).length + (plainCount ?? 0) < k)) throw new OptionError('case');
    const kind = values.kind ?? 'pq+mce';
    if (kind !== 'pq' && kind !== 'mce' && kind !== 'pq+mce') throw new OptionError('case');
    const event = values.event === undefined ? undefined : Number(values.event);
    if (event !== undefined && (!Number.isInteger(event) || event < 1)) throw new OptionError('case');
    const text = (v: string | undefined): string | undefined => {
      if (v === undefined || v.trim() === '') return undefined;
      if (v.length > 500 || /\p{Cc}/u.test(v)) throw new OptionError('case');
      return v.trim();
    };
    const title = text(values.title);
    const note = text(values.note);
    const actor = text(values.actor ?? values.collector ?? env[COLLECTOR_ENV]);
    // "case selectors <case> [list|add|remove] [values …]": add and remove
    // need at least one value.
    let selectorAction: 'list' | 'add' | 'remove' | undefined;
    if (sub === 'selectors') {
      const a = args[0] ?? 'list';
      if (a !== 'list' && a !== 'add' && a !== 'remove') throw new OptionError('case');
      if (a !== 'list' && args.length < 2) throw new OptionError('case');
      selectorAction = a;
    }
    const reportOut = sub === 'report' && values.out !== undefined && values.out.trim() !== '' ? resolveOutDir(values.out.trim(), cwd) : undefined;
    const performerRole = roleOf(values.role, 'case');
    const to = text(values.to);
    const location = text(values.location);
    // A hand-over names its recipient; a role change names person and role.
    if (sub === 'hand-over' && to === undefined) throw new OptionError('case');
    if (sub === 'role' && (actor === undefined || performerRole === undefined)) throw new OptionError('case');
    // "case device <case> add <record file> --confirm <fingerprint>" or
    // "case device <case> revoke <device id> --reason <why>".
    let device: NonNullable<CliOptions['caseCommand']>['device'];
    if (sub === 'device') {
      const a = args[0];
      if ((a !== 'add' && a !== 'revoke') || args.length !== 2) throw new OptionError('case');
      if (a === 'add') {
        const kinds = (values['device-kind'] ?? 'capture').split(',').map((k) => k.trim()).filter((k) => k !== '');
        if (kinds.length === 0 || new Set(kinds).size !== kinds.length || kinds.some((k) => !(DEVICE_KINDS as readonly string[]).includes(k))) throw new OptionError('case');
        const label = text(values.label);
        if (label !== undefined && label.length > 80) throw new OptionError('case');
        if (values.reason !== undefined) throw new OptionError('case');
        device = { action: 'add', file: resolveOutDir(args[1] as string, cwd), kinds: kinds as DeviceKind[], ...(label === undefined ? {} : { label }) };
      } else {
        if (!isDeviceId(args[1]) || values['device-kind'] !== undefined || values.label !== undefined) throw new OptionError('case');
        const why = values.reason ?? 'other';
        if (!(REVOKE_REASONS as readonly string[]).includes(why)) throw new OptionError('case');
        device = { action: 'revoke', deviceId: args[1] as string, reason: why as RevokeReason };
      }
    } else if (values['device-kind'] !== undefined || values.label !== undefined || values.reason !== undefined) throw new OptionError('case');
    const signingPassValue = values['signing-passphrase'];
    const signingPassphrase = signingPassValue === undefined ? undefined : ref(signingPassValue);
    if (signingPassphrase !== undefined && sub !== 'init' && sub !== 'sign' && sub !== 'device' && sub !== 'migrate') throw new OptionError('case');
    if (sub === 'migrate' && args.length !== 1) throw new OptionError('case');
    // "case device" needs --signing-passphrase on a plain case only; an
    // encrypted case uses its own signing key (checked when it runs).
    // Options that the sub-command would not use are refused rather than
    // silently dropped, so nobody believes they were recorded.
    if (to !== undefined && sub !== 'hand-over' && !(sub === 'device' && device?.action === 'add')) throw new OptionError('case');
    if (location !== undefined && sub !== 'hand-over' && sub !== 'receive' && sub !== 'open') throw new OptionError('case');
    if (values.revoke === true && sub !== 'role') throw new OptionError('case');
    if (values['despite-device-findings'] === true && sub !== 'encrypt') throw new OptionError('case');
    if (event !== undefined && sub !== 'prove' && sub !== 'receive') throw new OptionError('case');
    caseCommand = {
      ...(selectorAction === undefined ? {} : { selectorAction }),
      ...(device === undefined ? {} : { device }),
      ...(signingPassphrase === undefined ? {} : { signingPassphrase }),
      ...(reportOut === undefined ? {} : { reportOut }),
      sub,
      target: resolveOutDir(target, cwd),
      args: sub === 'add' || sub === 'verify-proof' || sub === 'encrypt' || sub === 'open' || sub === 'rekey' || sub === 'migrate' ? args.map((a) => resolveOutDir(a, cwd)) : args,
      ...(values['new-passphrase'] === undefined ? {} : { newPassphrase: ref(values['new-passphrase']) }),
      ...(values.confirm === undefined ? {} : { confirm: values.confirm.trim() }),
      ...((values.recipient ?? []).length === 0 ? {} : { recipients: values.recipient }),
      ...(passphrase === undefined ? {} : { passphrase }),
      ...(k === undefined ? {} : { shares: { k, holders: values.holder ?? [], variant: variant as 'A' | 'B', ...(plainCount === undefined ? {} : { plainCount }), ...(values['shares-out'] === undefined ? {} : { plainOut: resolveOutDir(values['shares-out'], cwd) }) } }),
      kind,
      ...((values['key-file'] ?? []).length === 0 ? {} : { keyFiles: (values['key-file'] ?? []).map((f) => resolveOutDir(f, cwd)) }),
      ...(identities.length === 0 ? {} : { identities }),
      ...((values.share ?? []).length === 0 ? {} : { shareFiles: (values.share ?? []).map((f) => resolveOutDir(f, cwd)) }),
      ...((values['age-identity'] ?? []).length === 0 ? {} : { ageIdentityFiles: (values['age-identity'] ?? []).map((f) => resolveOutDir(f, cwd)) }),
      ...(title === undefined ? {} : { title }),
      ...(note === undefined ? {} : { note }),
      ...(actor === undefined ? {} : { actor }),
      ...(performerRole === undefined ? {} : { performerRole }),
      ...(sub === 'add' && values['private-record'] === true ? { withPrivateRecord: true } : {}),
      ...(event === undefined ? {} : { event }),
      ...(to === undefined ? {} : { to }),
      ...(location === undefined ? {} : { location }),
      ...(sub === 'role' && values.revoke === true ? { revoke: true } : {}),
      ...(values['despite-device-findings'] === true ? { despiteDeviceFindings: true } : {}),
    };
  }
  // "search <input> [folders …]": the input is required; the places to
  // search come from the arguments, else --case, else the output folder.
  let search: CliOptions['search'];
  if (command === 'search') {
    const query = positionals[1];
    if (query === undefined || query.trim() === '') throw new OptionError('search');
    const limit = values.limit === undefined ? 50 : Number(values.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new OptionError('search');
    search = { query, paths: positionals.slice(2).map((p) => resolveOutDir(p, cwd)), limit };
  }
  if (command === 'wacz-key' && (positionals[1] === undefined || positionals[1].trim() === '')) throw new OptionError('wacz-key');
  // A pasted key is refused instead of being echoed back as a "name".
  const waczKey = values['wacz-key'] === undefined ? undefined : parseSecretRef(values['wacz-key']);
  if (values['wacz-key'] !== undefined && waczKey === undefined) throw new OptionError('wacz-key');
  let custody: CliOptions['custody'];
  if (command === 'custody') {
    // Exactly one of: an event (--action), the list, or catching up stamps.
    const mode = values.list === true ? 'list' : values['stamp-missing'] === true ? 'stamp-missing' : 'add';
    if ([values.list === true, values['stamp-missing'] === true, values.action !== undefined].filter(Boolean).length !== 1) throw new OptionError('action');
    const action = values.action as CustodyAction | undefined;
    if (mode === 'add' && (action === undefined || !CUSTODY_ACTIONS.includes(action) || action === 'captured')) throw new OptionError('action');
    const free = (v: string | undefined): string | undefined => {
      if (v === undefined || v.trim() === '') return undefined;
      if (v.length > 200 || /\p{Cc}/u.test(v)) throw new OptionError('action');
      return v.trim();
    };
    const target = free(values.to);
    const actor = free(values.actor ?? values.collector ?? env[COLLECTOR_ENV]);
    const note = free(values.note);
    const location = free(values.location);
    const performerRole = roleOf(values.role, 'action');
    const answers = values.event === undefined ? undefined : Number(values.event);
    if (answers !== undefined && (!Number.isInteger(answers) || answers < 1 || action !== 'received')) throw new OptionError('action');
    if (action === 'handed-over' && target === undefined) throw new OptionError('action');
    if (values['result-file'] !== undefined && values['result-capture'] !== undefined) throw new OptionError('action');
    if (mode !== 'add' && (values['result-file'] !== undefined || values['result-capture'] !== undefined || values.receipt !== undefined || target !== undefined || note !== undefined || location !== undefined || values.actor !== undefined || values.role !== undefined || answers !== undefined)) throw new OptionError('action');
    custody = {
      mode,
      ...(action === undefined ? {} : { action }),
      ...(target === undefined ? {} : { target }),
      ...(actor === undefined ? {} : { actor }),
      ...(performerRole === undefined ? {} : { performerRole }),
      ...(note === undefined ? {} : { note }),
      ...(location === undefined ? {} : { location }),
      ...(answers === undefined ? {} : { answers }),
      ...(values['result-file'] === undefined ? {} : { resultFile: resolveOutDir(values['result-file'], cwd) }),
      ...(values['result-capture'] === undefined ? {} : { resultCapture: resolveOutDir(values['result-capture'], cwd) }),
      ...(values.receipt === undefined ? {} : { receipt: resolveOutDir(values.receipt, cwd) }),
    };
  }
  // When saving, --role names the collector's part; it is recorded in the
  // chain's first line and, with --case, in the case log.
  const saveRole = command === 'save' ? roleOf(values.role, 'collector') : undefined;
  const input = command === 'save' ? positionals[0] : command === 'search' || command === 'device' ? undefined : positionals[1];
  // Protection level: from the option, else the environment, else standard.
  // An unknown name stops the run rather than falling back to a weaker level.
  const profileValue = values.profile ?? env[PROFILE_ENV];
  const profile = profileValue === undefined || profileValue.trim() === '' ? 'standard' : parseProtectionLevel(profileValue);
  if (profile === undefined) throw new OptionError('profile');
  // Proxy: from the option, else the environment. A bad value stops the run
  // rather than running without the proxy the user asked for.
  const proxyValue = values.proxy ?? env[PROXY_ENV];
  const proxy = proxyValue === undefined || proxyValue.trim() === '' ? undefined : parseProxy(proxyValue);
  if (proxyValue !== undefined && proxyValue.trim() !== '' && proxy === undefined) throw new OptionError('proxy');
  // --direct-time-sync only makes sense on the proxy path and with time sync on.
  if (values['direct-time-sync'] === true && (proxy === undefined || values['no-time-sync'] === true)) throw new OptionError('proxy');
  // With --case the case folder is the output folder.
  const caseDir = values.case === undefined || values.case.trim() === '' ? undefined : resolveOutDir(values.case.trim(), cwd);
  if (caseDir !== undefined && values.out !== undefined) throw new OptionError('case');
  const outValue = caseDir ?? values.out ?? env[OUT_DIR_ENV];
  const outDir = outValue === undefined || outValue.trim() === '' ? join(homedir(), 'Downloads') : resolveOutDir(outValue.trim(), cwd);
  return {
    outDir,
    adblock: values['no-adblock'] !== true,
    tlp,
    pdfaCheck,
    ...(values['no-time-sync'] === true ? {} : { timeSource }),
    timestamp: values['no-timestamp'] !== true,
    trustedList: values['no-trusted-list'] !== true,
    networkEvidence: values['no-network-evidence'] !== true,
    tdmCheck: values['no-tdm-check'] !== true,
    ...(proxy === undefined ? {} : { proxy }),
    directTimeSync: values['direct-time-sync'] === true,
    // An explicit switch wins over the level's default.
    timestampAll: values['no-timestamp-all'] === true ? false : (values['timestamp-all'] ?? levelProfile(profile).defaults.timestampAll),
    profile,
    allowSyncedFolder: values['allow-synced-folder'] === true,
    ...(values['case-fingerprint'] === undefined ? {} : { caseFingerprint: values['case-fingerprint'] }),
    replacePin: values['replace-pin'] === true,
    addSigningKey: values['add-signing-key'] === true,
    forceUnsigned: values['force-unsigned'] === true,
    ...(waczKey === undefined ? {} : { waczKey }),
    article: values['no-article'] !== true,
    mhtml: values['no-mhtml'] !== true,
    screenshot: values['no-screenshot'] !== true,
    wacz: values['no-wacz'] !== true,
    json: values.json === true,
    bundle,
    ...(tsa === undefined ? {} : { tsa }),
    ...(rating === undefined ? {} : { rating }),
    ...collectorOptions(values, env),
    topics: uniqueTopics(topics),
    tags: uniqueTags(tags),
    command,
    ...(caseCommand === undefined ? {} : { caseCommand }),
    ...(deviceCommand === undefined ? {} : { deviceCommand }),
    ...(devicePassphrase === undefined ? {} : { devicePassphrase }),
    ...(values['no-device'] === true ? { noDevice: true as const } : {}),
    ...(search === undefined ? {} : { search }),
    ...(caseDir === undefined ? {} : { caseDir }),
    ...(custody === undefined ? {} : { custody }),
    ...(saveRole === undefined ? {} : { performerRole: saveRole }),
    ...(input === undefined ? {} : { input }),
    ...(values.chrome === undefined ? {} : { chromePath: values.chrome }),
    timeoutSeconds,
    locale,
    help: values.help === true,
    version: values.version === true,
  };
}
