/**
 * What: One run of the command-line tool: read the list, save every page,
 *   print a summary.
 * Why: Pages are saved one after the other, each with a time limit, so one
 *   slow or broken page cannot stop the rest.
 * Security/quality: Output goes only into the chosen folder (default:
 *   the user's Downloads folder).
 *   Errors are collected per address and listed at the end; the exit code
 *   tells scripts whether everything worked.
 */
import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdir, mkdtemp, readdir, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { writeSync } from 'node:fs';
import { arch, homedir, release, tmpdir, type } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { levelProfile, articleFileFor, buildCaptureLog, type CaseEvent, type CaseProof, buildNetworkEvidence, captureEffectsFor, captureReport, evidenceForCapture, StepLog, type CaptureLog, formatIsoWithOffset, localOffsetMinutes, TOOL_NAME, TOOL_VERSION, type AdBlocking, type Capture, type ClockInfo, type Identifiers, deviceRecordProblem, type DeviceRecord } from '@print-to-pdf/core';
import { cacheFolder, loadFilterSet, type FilterSet } from './adblock.ts';
import { capturePageAt, launchChrome } from './browser.ts';
import { parseLinkList } from './link-list.ts';
import { buildPdfA3, settlePdfA2 } from './pdfa.ts';
import { findValidator, type PdfStays, type Validator } from './validate.ts';
import { syncClock, TIME_SOURCES } from './timesync.ts';
import { loadExtractor } from './extractor.ts';
import { captureFolders, checkFolder, type CaptureSource } from './check.ts';
import { buildWacz } from './warc.ts';
import { describeRef, readSecret, resolveCredentials, SecretError, type Credentials } from './secrets.ts';
import { checkWaczSignature, loadWaczKey, publicKeyOf, waczSigner, WACZ_SIGNING_STANDARD, writeNewWaczKey } from './waczsign.ts';
import { DEFAULT_AUTHORITIES, stampBytes, type Authority } from './timestamp.ts';
import { qualificationRecord, qualifiedLevel, type QualifiedLevel } from './qualification.ts';
import { trustedLists, type ListCheck, type TrustedLists } from './trustedlist.ts';
import { diskEncryption, findSyncService, spotlightSkips } from './syncedfolder.ts';
import { CaseError, checkProof, guardPlainCase, initCase, onlyDeviceFindings, plainPinId, readCase, sharesOfUnread, sharesToReport, type CaseCheck, type FinishedStep, type RegisterProof } from './case.ts';
import { checkAnyCase, comparePin, guardAnyCase, isAnyPlainCase, legacyCaseAround, proveAnyCase, readAnyCase, recordAnyChainHead, requireOcflCase } from './caseops.ts';
import { isOcflCase, type CaseStore } from './casestore.ts';
import { notRealEntries, refuseNotReal } from './caseentries.ts';
import { guardOcflCase, importCapture, importLegacyCase, initOcflCase, materialiseCase, claimCaseTarget, keepMarker, releaseCaseTarget, releaseCaseTargetSync, type MarkerState, type MoveFs, ocflDevice, ocflRemoveOrNote, ocflSign, ocflTransfer, proveOcflRegister, tellingFinishedSteps } from './ocflcase.ts';
import { copyCase, type CreateFile, isDriveFull, isUnchanged, temporaryFolderError } from './casecopy.ts';
import { type PlaceOptions, type PlacePoint, refuseIncomplete } from './caseplace.ts';
import { appendToEncryptedCase, checkEncryptable, checkSeal, CryptError, type EncryptOptions, type EncryptPlacing, encryptCase, encryptedCaseDevice, encryptedCaseTransfer, encryptedFilesIn, FORMAT_V2, hasEncryptedFiles, isEncryptedCase, lookTwice, openAndRecord, openCase, rekeyCase, resealCase, destroyCase, type SealCheck, signCase, type StepReport } from './casecrypt.ts';
import { fingerprintOf, type SigningInfo } from './casesign.ts';
import { onSignal, removeOnSignal, removePlain } from './cleanup.ts';
import { continuesPin, normaliseFingerprint, pinAt, pinFile, readPin, writePin, type Pin } from './casesign.ts';
import { joinKeys, KeyError, makeKeyFiles, parseRecipient, parseSecret, type PublicRecipient } from './casekeys.ts';
import { checkTdm, type TdmCache } from './tdm.ts';
import { loadReferences, overdue } from './references.ts';
import { buildPrivateRecord } from './privaterecord.ts';
import { addCustodyEvent, CustodyError, isPlainCase, listCustody, stampMissing, writeReceipt, type LineStamper } from './custody.ts';
import { CASE_LOG_FILE, deviceRegister, type Locale } from '@print-to-pdf/core';
import { namingLeftLocks } from './filelock.ts';
import { type CaseState, cliMessages, type CliMessages } from './messages.ts';
import { PlainSignError, type SignHooks } from './plainsign.ts';
import type { ShareSearch } from './sharesearch.ts';
import { shown, shownMessages } from './showntext.ts';
import { namingLeftFolders, OCFL_FOLDER, UnreadableError } from './ocfl.ts';
import { readPlainText } from './plainfile.ts';
import { createDevice, DeviceError, deviceFingerprint, devicePaths, readDeviceRecord, setActiveDevice, unlockDevice } from './device.ts';
import { collectionMessages } from './collectionmessages.ts';
import { runCaseReport, runCaseSelectors, runSearch } from './collectioncommands.ts';
import { OptionError, readOptions, resolveOutDir, type OptionName } from './options.ts';
import { checkProxy, installProxyFetch, proxyLabel, PROXY_VIA, type Proxy } from './netpath.ts';
import { packBundle, rebuildIndex, saveBundle } from './writer.ts';

/** Where text output goes; replaceable in tests. */
export interface Output {
  readonly out: (line: string) => void;
  readonly err: (line: string) => void;
}

/** Exit codes: everything saved, some pages failed, wrong use. */
export const EXIT = { ok: 0, someFailed: 1, usage: 2 } as const;

/**
 * What: Reads the link list from a file or, for "-", from standard input.
 * Why: Lists may come from other programs through a pipe.
 * Security/quality: Reads as UTF-8 text only.
 */
async function readInput(input: string): Promise<string> {
  if (input !== '-') return readFile(input, 'utf8');
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk as Uint8Array));
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * What: Rejects a promise that takes longer than the time limit.
 * Why: Loading has its own limit, but printing a huge page can also hang.
 * Security/quality: The timer is always cleared, so the process can exit.
 */
async function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * What: Turns any error into a short, readable reason.
 * Why: The summary should not show stack traces.
 * Security/quality: Uses only the message text.
 */
function reason(error: unknown, timedOut: string): string {
  if (error instanceof Error) {
    return error.name === 'TimeoutError' ? timedOut : error.message.split('\n')[0] ?? error.name;
  }
  return String(error);
}

/**
 * What: The text for an error of a case, with all it says about itself; none
 *   for any other error.
 * Why: Every command that touches a case answers the same way, also when a
 *   file inside it could not be read.
 * Security/quality: Names files and line numbers, never content.
 */
function caseText(m: CliMessages, error: unknown): string | undefined {
  if (error instanceof CaseError) return m.caseProblem(error.reason, error.message, error.entry);
  return error instanceof UnreadableError ? m.caseProblem('unreadable', error.path) : undefined;
}

/**
 * What: Refuses an encrypted case with the given reason. A plain case that
 *   only holds an entry with a name of the encrypted layout is refused, too,
 *   but with the name of that entry.
 * Why: An own folder called "keys" does not make a case encrypted. Whoever
 *   is told so would leave an older case where it is.
 * Security/quality: Refused either way, as someone may have changed
 *   case.json. Only a plain log or storage next to it changes the words.
 */
async function refuseEncrypted(dir: string, reason: 'encrypted' | 'move-encrypted'): Promise<void> {
  if (!(await isEncrypted(dir))) return;
  const there = (name: string): Promise<boolean> => lstat(join(dir, name)).then(() => true, () => false);
  if (!(await isEncryptedCase(dir)) && ((await there(OCFL_FOLDER)) || (await there(CASE_LOG_FILE)))) throw new CaseError('foreign-entry', (await encryptedFilesIn(dir)).join(', '));
  throw new CaseError(reason, dir);
}

/**
 * What: Tells whether a folder is an encrypted case, by its case.json or by
 *   the files it holds.
 * Why: Commands for plain cases must refuse it with that reason and not, say,
 *   as a case whose log is missing.
 * Security/quality: Either sign is enough, so removing one hides nothing.
 */
async function isEncrypted(dir: string): Promise<boolean> {
  return (await isEncryptedCase(dir)) || (await hasEncryptedFiles(dir));
}

/** Largest accepted gap between retrieval time and time-stamp time. */
const MAX_STAMP_GAP_MS = 10 * 60_000;

/** Name and version of the event format written with --json. */
export const EVENT_SCHEMA = 'print-to-pdf/event';
export const EVENT_SCHEMA_VERSION = 1;

/**
 * What: Builds one --json event.
 * Why: Every line names its format and type, so programs can check what
 *   they read and skip unknown event types.
 * Security/quality: Plain data; JSON.stringify escapes line breaks inside
 *   values, so one event is always exactly one line.
 */
function event(type: string, fields: Record<string, unknown>): Record<string, unknown> {
  return { schema: EVENT_SCHEMA, schemaVersion: EVENT_SCHEMA_VERSION, event: type, ...fields };
}

/**
 * What: Counts identifier candidates of a capture.
 * Why: Shown in the progress output as a quick hint.
 * Security/quality: Pure helper.
 */
function countIds(capture: Capture): number {
  const ids: Identifiers = capture.page?.identifiers ?? {};
  return Object.values(ids).reduce((sum: number, list: readonly string[] | undefined) => sum + (list?.length ?? 0), 0);
}

/**
 * What: Makes the function that time-stamps one line of a chain of custody.
 * Why: Chain lines get the same kind of time-stamp as the manifest, from
 *   the same authorities (and with the same log-in), so the order of events
 *   is fixed by an independent party.
 * Security/quality: Only the SHA-256 of the line is sent; every answer is
 *   fully checked before it is used (stampBytes). A failure returns
 *   undefined and is reported by the caller.
 */
function lineStamper(authorities: readonly Authority[], credentials: Credentials | undefined, lists: TrustedLists | undefined, all = false): LineStamper {
  const stampOptions = {
    ...(credentials === undefined ? {} : { credentials }),
    ...(lists === undefined ? {} : { anchors: (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain) }),
  };
  return async (line) => {
    if (!all) {
      const stamped = await stampBytes(line, authorities, stampOptions);
      return stamped.result === undefined ? undefined : { response: stamped.result.response, genTime: stamped.result.genTime };
    }
    // With --timestamp-all every authority stamps the line on its own; the
    // first answer in list order is the main stamp, the rest are kept too.
    const each = await Promise.all(authorities.map((a) => stampBytes(line, [a], stampOptions)));
    const got = each.flatMap((e) => (e.result === undefined ? [] : [e.result]));
    const [main, ...extra] = got;
    return main === undefined ? undefined : { response: main.response, genTime: main.genTime, extra: extra.map((e) => e.response) };
  };
}

/**
 * What: Short text about the trusted-list result for the console.
 * Why: Users should see which list and which service backed the result,
 *   or why the list could not confirm it.
 * Security/quality: Pure; uses only public list data.
 */
function listDetail(list: ListCheck | undefined): string {
  if (list === undefined) return '';
  if (list.outcome === 'granted') {
    const stale = list.list?.stale === true || list.lotl?.stale === true ? ' – older copy of the list (download failed)' : '';
    return `${list.list?.territory ?? ''} ${list.list?.sequence ?? ''}: ${list.provider ?? ''} – ${list.service ?? ''}${stale}`.trim();
  }
  return list.problem ?? list.outcome;
}

/**
 * What: Picks the message for a bad option value.
 * Why: Each option explains its own allowed values.
 * Security/quality: Pure lookup.
 */
function optionMessage(m: ReturnType<typeof cliMessages>, option: OptionName): string {
  switch (option) {
    case 'tlp': return m.badTlp;
    case 'rating': return m.badRating;
    case 'pdfa-check': return m.badCheck;
    case 'time-server': return m.badTimeServer;
    case 'tsa': return m.badTsa;
    case 'tsa-auth': return m.badTsaAuth;
    case 'bundle': return m.badBundle;
    case 'topic': return m.badTopic;
    case 'tag': return m.badTag;
    case 'collector': return m.badCollector;
    case 'action': return m.badAction;
    case 'wacz-key': return m.badWaczKey;
    case 'profile': return m.badProfile;
    case 'case': return m.badCase;
    case 'search': return m.badSearch;
    case 'proxy': return m.badProxy;
    case 'device': return m.badDevice;
  }
}

/**
 * Case sub-commands that write case log lines (into a plain case, or as a
 * key holder's step into an encrypted one: opening, rekeying and making a
 * case with key shares record events too).
 */
const LINE_WRITING_SUBS: ReadonlySet<string> = new Set(['init', 'add', 'remove', 'note', 'hand-over', 'receive', 'role', 'device', 'open', 'rekey', 'encrypt']);

/**
 * What: The first reason a case fails its check, as the refusal to encrypt
 *   names it, in the user's language where the tool has words for it.
 * Why: Storage files and signature findings are recorded in English (also
 *   for the JSON output); a German refusal must not show English labels.
 * Security/quality: Only labels are translated; file names and numbers
 *   stay exactly as found, so the user can look them up.
 */
function notIntactDetail(pre: CaseCheck, m: CliMessages): string {
  if (pre.problem !== undefined) return pre.problem;
  const named = (pre.storage?.strange?.length ?? 0) + (pre.storage?.orphans?.length ?? 0);
  const raw = (pre.storage?.problems ?? []).slice(0, Math.max(0, (pre.storage?.problems.length ?? 0) - named));
  if (raw[0] !== undefined) return raw[0];
  if (pre.storage?.strange?.[0] !== undefined) return m.storageFinding('strange', pre.storage.strange[0]);
  if (pre.storage?.orphans?.[0] !== undefined) return m.storageFinding('orphan', pre.storage.orphans[0]);
  if (pre.signatures?.problems[0] !== undefined) return m.signatureFinding(pre.signatures.problems[0]);
  if (pre.fingerprintMismatch !== undefined) return `fingerprint ${pre.fingerprintMismatch.found}`;
  return m.caseCheckFailedHint;
}

/**
 * What: Turns a system error (no space, no permission) during an opening
 *   into the case error "move-failed", naming the file and the code; where
 *   the error names no file, the folder being written is named instead.
 * Why: The generic text would blame the encrypted case ("cannot read")
 *   when the cause is the disk the copy goes to, and a reason without a
 *   place does not tell the user which disk to look at.
 * Security/quality: The tool's own errors pass unchanged; only a path the
 *   tool chose itself is added, nothing from the case's contents. Exported
 *   for its tests only.
 */
export function moveFailedError(error: unknown, where: string): unknown {
  const e = error as NodeJS.ErrnoException;
  if (error instanceof CaseError || error instanceof CryptError || typeof e?.code !== 'string') return error;
  return new CaseError('move-failed', `${e.path ?? where} (${e.code})`);
}

/**
 * What: Points where a test can hold a run (or change a case meanwhile),
 *   and the file system steps of a case move it can replace.
 * Why: Stop signals during "case open" must be tested on the real command,
 *   at a known step: after the target is claimed, while the opening is
 *   being recorded and decrypted ("open-recording", right before that step
 *   starts, so the notice for an unknown outcome is in force), and after
 *   the opening is recorded; and a case that changes between its check
 *   and encrypting ("encrypt-checked") must be tested the same way. The
 *   "place-" points are those of an encrypted case being put in place.
 * Security/quality: Only code can pass these (run's last argument); the
 *   command line and the environment never reach them.
 */
export interface RunHooks {
  readonly pause?: (point: PlacePoint | 'open-claimed' | 'open-recording' | 'open-recorded' | 'encrypt-copied' | 'encrypt-checked' | 'encrypt-written' | 'encrypt-locking') => Promise<void>;
  readonly moveFs?: MoveFs;
  readonly copyCreate?: CreateFile;
  readonly sign?: Pick<SignHooks, 'pause' | 'fs'>;
}

/**
 * What: Runs the tool with the given arguments and returns the exit code.
 * Why: Separate from process handling, so it can be called from tests.
 * Security/quality: The browser is closed in every case; hooks are for
 *   tests only (RunHooks).
 */
export async function run(argv: readonly string[], env: NodeJS.ProcessEnv, streams: Output, hooks: RunHooks = {}): Promise<number> {
  // The proxy path is put in place before anything else runs and taken away
  // only after the command has ended, so no step of any command can reach
  // the network outside it. Bad options are reported by runCommand.
  let proxy: Proxy | undefined;
  let locale: Locale = 'de';
  try {
    ({ proxy, locale } = readOptions(argv, env));
  } catch {
    proxy = undefined;
  }
  // A lock file the command could not remove is named at its end.
  const command = (): Promise<number> => namingLeftLocks((lock) => streams.err(shownMessages(cliMessages(locale)).messages.lockLeft(lock)), () => {
    // Told at once, so it is said even if the command fails afterwards.
    const finished: FinishedStep[] = [];
    const tell = (step: FinishedStep): void => {
      finished.push(step);
      streams.err(shownMessages(cliMessages(locale)).messages.caseFinishedFirst(step));
    };
    const leftFolders: string[] = [];
    const nameFolder = (folder: string, stored: boolean): void => {
      leftFolders.push(folder);
      streams.err(shownMessages(cliMessages(locale)).messages.workFolderLeft(folder, stored));
    };
    return tellingFinishedSteps(tell, () => namingLeftFolders(nameFolder, () => runCommand(argv, env, streams, hooks, finished, leftFolders)));
  });
  if (proxy === undefined) return command();
  const restore = installProxyFetch(proxy);
  try {
    return await command();
  } finally {
    restore();
  }
}

/**
 * What: Tells whether case.json says the case was made before version 0.22,
 *   the first that gave encrypted cases a signing key.
 * Why: Only then may a missing signature be put down to the case's age.
 * Security/quality: The field is not protected, so it only chooses the
 *   wording of a note; a missing or strange version counts as "no".
 */
async function beforeSigning(dir: string): Promise<boolean> {
  const version = await readPlainText(join(dir, 'case.json')).then((t) => (JSON.parse(t) as { tool?: { version?: unknown } }).tool?.version).catch(() => undefined);
  const minor = typeof version === 'string' ? /^0\.([0-9]{1,4})\./u.exec(version)?.[1] : undefined;
  return minor !== undefined && Number(minor) < 22;
}

/**
 * What: Tells whether an encrypted case is in an older format than the
 *   current one (only version 0.18 wrote such cases).
 * Why: It takes no capture, no log line and no signing key, so the advice to
 *   the user is another: "case rekey".
 * Security/quality: Only for choosing a text and stopping early; every command
 *   that changes a case checks the format again itself. An unreadable
 *   case.json is an error here; where only a text depends on it, the caller
 *   goes on without.
 */
async function inOldFormat(dir: string): Promise<boolean> {
  return (JSON.parse(await readPlainText(join(dir, 'case.json'))) as { encrypted?: { format?: unknown } }).encrypted?.format !== FORMAT_V2;
}

/**
 * What: Reads the lines of a case's seal.
 * Why: They are compared with the state this device has seen last.
 * Security/quality: None if the seal cannot be read, which never counts as
 *   continuing a known state.
 */
async function sealLinesOf(dir: string): Promise<string[]> {
  return readFile(join(dir, 'seal.jsonl'), 'utf8').then((t) => t.split('\n').filter((l) => l !== ''), () => []);
}

/**
 * What: Sorts what the case check found for the notice on a waiting step.
 * Why: Only a case whose sole problem is the trace of a key may be told
 *   that repeating "add a signing key" probably helps.
 * Security/quality: A destroyed case, or one with any other finding,
 *   counts as damaged; so does one this device knows in a later state, or a
 *   folder that held another case ("notAsKnown"), which the check of the
 *   case alone cannot see.
 */
function stateOf(r: SealCheck, notAsKnown: boolean): CaseState {
  if (notAsKnown) return 'damaged';
  if (r.ok) return 'whole';
  return r.destroyed === undefined && r.structuralOk === true && r.signature?.problem === 'signing-removed' ? 'keyGone' : 'damaged';
}

/**
 * What: Tells the user what became of a key holder's step that was cut
 *   short: finished, thrown away, or still waiting, and why.
 * Why: Every command that works on an encrypted case says the same, before
 *   its own work.
 * Security/quality: "state" is the finding about the case itself, so a
 *   waiting step never sounds like a damaged case, nor the other way round.
 *   A key added by a step that was finished later is named as unconfirmed.
 *   Files that were replaced are named even if the step still waits.
 */
function tellStep(io: Output, m: CliMessages, step: StepReport, state: CaseState): void {
  if (step.outcome === 'waiting') {
    io.err(m.stepWaiting({ wait: step.wait ?? { why: 'failed', detail: '' }, ...(step.kind === undefined ? {} : { kind: step.kind }), staged: step.staged ?? [], unreadable: step.unreadable === true }, state));
  } else if (step.outcome !== 'none') io.err(m.pendingFinished(step.outcome, step.signed === true));
  if (step.replaced !== undefined && step.replaced.length > 0) io.err(m.stepReplaced(step.replaced));
  if (step.outcome === 'finished' && step.kind === 'signing-key') io.err(m.stepUnconfirmed);
}

/**
 * What: Words what a user should compare when this device remembers no
 *   state of a signed case: last line, devices registered and revoked.
 * Why: Without a remembered state an older, genuine version of the case
 *   looks like the current one; only a person can tell.
 * Security/quality: Says what the case claims, not that it is current.
 */
function stateToCompare(events: readonly CaseEvent[], m: CliMessages): string {
  const last = events[events.length - 1];
  const devices = [...deviceRegister(events).devices.entries()];
  return m.caseStateToCompare(last?.seq ?? 0, last?.at ?? '-', devices.filter(([, d]) => d.revoked === undefined).map(([id]) => id), devices.filter(([, d]) => d.revoked !== undefined).map(([id]) => id));
}

/**
 * What: Runs one command with options already known to be on the right
 *   network path.
 * Why: Kept apart from run(), which sets up the network path around it.
 * Security/quality: The browser is closed in every case. "finished" and
 *   "leftFolders" fill while the command runs (see tellingFinishedSteps and
 *   namingLeftFolders); each entry goes into one event only.
 */
async function runCommand(argv: readonly string[], env: NodeJS.ProcessEnv, streams: Output, hooks: RunHooks, finished: FinishedStep[], leftFolders: string[]): Promise<number> {
  let io = streams;
  let options;
  try {
    options = readOptions(argv, env);
  } catch (error) {
    const m = cliMessages('de');
    const text =
      error instanceof RangeError ? m.badTimeout
      : error instanceof OptionError ? optionMessage(m, error.option)
      : String((error as Error).message);
    if (argv.includes('--json')) streams.out(JSON.stringify(event('error', { code: 'usage', message: text })));
    io.err(text);
    io.err(m.usage);
    return EXIT.usage;
  }
  // Values from a case go into every message without control characters;
  // JSON gets the text with the values as they are (see showntext.ts).
  const { messages: m, original } = shownMessages(cliMessages(options.locale));
  // With --json, standard output carries only JSON lines; the readable
  // messages move to standard error, so both can be used at once.
  const emit = (type: string, fields: Record<string, unknown>): void => {
    // Steps of a stopped run finished since the last event go with the next.
    const steps = finished.splice(0);
    const folders = leftFolders.splice(0);
    if (options.json) streams.out(JSON.stringify(event(type, { ...fields, ...(typeof fields['message'] === 'string' ? { message: original(fields['message']) } : {}), ...(steps.length === 0 ? {} : { finishedSteps: steps }), ...(folders.length === 0 ? {} : { leftFolders: folders }) })));
  };
  if (options.json) io = { out: streams.err, err: streams.err };
  // What: Names the entries a move or an opening left in its target when it
  //   was stopped by a signal (not provably its own, or changed), and says
  //   so when a step of taking back failed ("incomplete"). Either way the
  //   marker stays, and both messages say that; if it is missing and could
  //   not be made anew, or could not be checked, another message says so
  //   instead.
  // Why: Taking back on Ctrl+C never removes them, so the user must learn
  //   what stays; the process ends right after, so it writes at once.
  // Security/quality: Written straight to the error output, nothing else.
  const stopLeft = (target: string, left: readonly string[], incomplete: boolean, marker: MarkerState): void => {
    if (marker !== 'there') {
      writeSync(2, `${marker === 'missing' ? m.caseStopUnmarked(target, left) : m.caseStopMarkerUnknown(target, left)}\n`);
      return;
    }
    if (incomplete) writeSync(2, `${m.caseStopIncomplete(target)}\n`);
    if (left.length > 0) writeSync(2, `${m.caseStopLeft(target, left)}\n`);
  };
  // What: Names a private folder of the PDF/A check that could not be
  //   removed.
  // Why: Every command that checks PDFs says it the same way; on a stop
  //   signal the process ends right after, so it is then written at once.
  // Security/quality: An unencrypted copy of a PDF may be in it, so it is
  //   never passed over in silence; only its path and the reason are shown.
  const pdfStays: PdfStays = (folder, error, stopped) => {
    const text = m.pdfCopyLeft(folder, (error as NodeJS.ErrnoException).code ?? reason(error, ''));
    if (stopped) writeSync(2, `${text}\n`);
    else io.err(text);
  };
  if (options.help) {
    io.out(m.usage);
    return EXIT.ok;
  }
  if (options.version) {
    io.out(`${TOOL_NAME} ${TOOL_VERSION}`);
    const refs = loadReferences();
    if (refs.length > 0) {
      io.out(m.referencesHeader);
      for (const r of refs) io.out(m.referenceLine(options.locale === 'de' ? (r.nameDe ?? r.name) : r.name, r.asOf, r.checkedAt));
    }
    return EXIT.ok;
  }
  const indexLists = trustedLists();
  if (options.command === 'index') {
    const folder = options.input === undefined ? options.outDir : resolveOutDir(options.input, process.cwd());
    try {
      // The trusted lists are needed to recognise qualified time-stamps whose
      // root the computer does not know; they are only loaded if such a
      // time-stamp is found.
      const result = await rebuildIndex(folder, options.trustedList ? (chain) => indexLists.anchors(chain) : undefined);
      for (const name of result.incomplete) io.err(m.incompleteFolder(name));
      io.out(m.indexRebuilt(result.entries, folder));
      emit('index', { folder, entries: result.entries, incomplete: result.incomplete });
      return result.incomplete.length > 0 ? EXIT.someFailed : EXIT.ok;
    } catch (error) {
      io.err(m.cannotRead(folder, reason(error, '')));
      emit('error', { code: 'usage', message: m.cannotRead(folder, reason(error, '')) });
      return EXIT.usage;
    }
  }
  // The device key: "device init|show|export" manage it; every command that
  // writes chain or case log lines signs them with it when it exists. The
  // passphrase is read once per run, by reference only.
  const devicePassphrase = async (): Promise<string | number> => {
    if (options.devicePassphrase === undefined) {
      io.err(m.deviceLocked);
      emit('error', { code: 'usage', message: m.deviceLocked });
      return EXIT.usage;
    }
    try {
      return (await readSecret(options.devicePassphrase, env)).value;
    } catch (error) {
      const text = error instanceof SecretError ? m.secretProblem(error.reason, error.message) : m.secretProblem('failed', describeRef(options.devicePassphrase));
      io.err(text);
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    }
  };
  const deviceFailed = (error: unknown): number => {
    const text = error instanceof DeviceError ? m.deviceProblem(error.reason, error.message) : reason(error, '');
    io.err(text);
    emit('error', { code: 'usage', message: text });
    return EXIT.usage;
  };
  if (options.command === 'device') {
    const d = options.deviceCommand as NonNullable<typeof options.deviceCommand>;
    try {
      if (d.sub === 'init') {
        const pass = await devicePassphrase();
        if (typeof pass === 'number') return pass;
        const record = await createDevice(pass, env);
        io.out(m.deviceCreated(record.deviceId, deviceFingerprint(record), devicePaths(env).folder));
        emit('device', { deviceId: record.deviceId, fingerprint: deviceFingerprint(record), made: true });
        return EXIT.ok;
      }
      const record = await readDeviceRecord(env);
      if (record === undefined) {
        io.err(m.deviceNone(devicePaths(env).folder));
        emit('error', { code: 'usage', message: m.deviceNone(devicePaths(env).folder) });
        return EXIT.usage;
      }
      if (d.sub === 'export') {
        await writeFile(d.file as string, `${JSON.stringify(record, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
        io.out(m.deviceExported(d.file as string, deviceFingerprint(record)));
        emit('device', { deviceId: record.deviceId, fingerprint: deviceFingerprint(record), file: d.file });
        return EXIT.ok;
      }
      io.out(m.deviceShown(record.deviceId, deviceFingerprint(record), devicePaths(env).record));
      emit('device', { deviceId: record.deviceId, fingerprint: deviceFingerprint(record) });
      return EXIT.ok;
    } catch (error) {
      return deviceFailed(error);
    }
  }
  // Commands that write lines unlock the device key first, so a wrong
  // passphrase stops the run before anything is written.
  const writesLines =
    options.command === 'save' ||
    (options.command === 'custody' && options.custody?.mode === 'add') ||
    (options.command === 'case' && LINE_WRITING_SUBS.has(options.caseCommand?.sub ?? 'check'));
  setActiveDevice(undefined);
  if (writesLines && options.noDevice !== true) {
    try {
      const record = await readDeviceRecord(env);
      if (record !== undefined) {
        const pass = await devicePassphrase();
        if (typeof pass === 'number') return pass;
        setActiveDevice(await unlockDevice(pass, env));
      }
    } catch (error) {
      return deviceFailed(error);
    }
  }
  // Single-line commands (custody, case) stamp each new line like the
  // manifest: same authority, same log-in, unless stamps are switched off.
  // Log-in data is read once; a problem stops the command.
  const singleStamper = async (): Promise<{ stamper: LineStamper | undefined } | number> => {
    if (!options.timestamp) return { stamper: undefined };
    let lineCredentials: Credentials | undefined;
    if (options.tsa?.auth !== undefined) {
      try {
        lineCredentials = await resolveCredentials(options.tsa.auth, env);
      } catch (error) {
        const text = error instanceof SecretError ? m.secretProblem(error.reason, error.message) : m.secretProblem('failed', describeRef(options.tsa.auth.secret));
        io.err(text);
        emit('error', { code: 'usage', message: text });
        return EXIT.usage;
      }
    }
    const lineLists = options.tsa !== undefined && options.trustedList ? indexLists : undefined;
    const lineAuthorities = options.tsa === undefined ? DEFAULT_AUTHORITIES : options.timestampAll ? [options.tsa, ...DEFAULT_AUTHORITIES] : [options.tsa];
    return { stamper: lineStamper(lineAuthorities, lineCredentials, lineLists, options.timestampAll) };
  };
  if (options.command === 'wacz-key') {
    const file = resolveOutDir(options.input ?? '', process.cwd());
    try {
      const made = await writeNewWaczKey(file);
      io.out(m.waczKeyWritten(file, made.publicKey, made.sha256));
      emit('wacz-key', { file, publicKey: made.publicKey, publicKeySha256: made.sha256 });
      return EXIT.ok;
    } catch {
      io.err(m.badWaczKey);
      emit('error', { code: 'usage', message: m.badWaczKey });
      return EXIT.usage;
    }
  }
  if (options.command === 'search') {
    // Without folders, search the case given with --case, else the output
    // folder. The index is built in memory only (see search.ts).
    return runSearch(options.search as NonNullable<typeof options.search>, [options.caseDir ?? options.outDir], options.locale, { out: io.out, err: io.err, emit });
  }
  if (options.command === 'case') {
    const c = options.caseCommand as NonNullable<typeof options.caseCommand>;
    // Selectors and the report work on plain cases only and refuse
    // encrypted folders themselves (see caseselectors.ts, casereport.ts).
    if (c.sub === 'selectors') return runCaseSelectors(c.target, c.selectorAction ?? 'list', c.args.slice(1), options.locale, { out: io.out, err: io.err, emit });
    if (c.sub === 'report') {
      let validator: Validator = { kind: 'none', label: '', check: () => Promise.resolve('error' as const) };
      if (options.pdfaCheck === 'off') io.out(m.checkOff);
      else {
        validator = await findValidator(options.pdfaCheck, pdfStays);
        io.out(validator.kind === 'none' ? m.checkMissing : m.checkReady(validator.label));
      }
      return runCaseReport(
        c.target,
        {
          locale: options.locale,
          validator,
          ...(c.reportOut === undefined ? {} : { out: c.reportOut }),
          ...(options.chromePath === undefined ? {} : { chromePath: options.chromePath }),
          // Same network path as a capture: the browser goes through the
          // proxy, never directly (see casereport.ts).
          ...(options.proxy === undefined ? {} : { proxy: options.proxy }),
          ...(options.trustedList ? { lists: indexLists } : {}),
        },
        { out: io.out, err: io.err, emit },
      );
    }
    // Every command but the check refuses a case with a link or a special
    // file in it before it does anything. The check names them; without a
    // real case.json that is all it can say.
    if (c.sub !== 'init' && c.sub !== 'keygen' && c.sub !== 'verify-proof') {
      const notReal = await notRealEntries(c.target);
      const text = m.caseProblem('not-real', notReal.join(', '));
      if (c.sub === 'check' && notReal.includes(join(c.target, 'case.json'))) {
        for (const line of [m.caseCheckBad, `        ${text}`, `        ${m.caseRestUnchecked}`]) io.err(line);
        emit('case', { action: 'check', ok: false, notReal, restUnchecked: true });
        return EXIT.someFailed;
      }
      if (c.sub !== 'check' && notReal.length > 0) {
        io.err(text);
        emit('error', { code: 'usage', message: text });
        return EXIT.usage;
      }
    }
    // An encrypted case that is still being placed, or whose run was ended
    // hard, may have all its files already; no command works on it.
    if (c.sub !== 'init' && c.sub !== 'keygen' && c.sub !== 'verify-proof' && (await isEncrypted(c.target))) {
      try {
        await refuseIncomplete(c.target);
      } catch {
        const text = m.caseProblem('incomplete', c.target);
        io.err(text);
        emit('error', { code: 'usage', message: text });
        return EXIT.usage;
      }
    }
    // A folder with encrypted files is never handled as a plain case, even
    // if its case.json says so (that file is not protected by any key).
    if ((c.sub === 'add' || c.sub === 'remove' || c.sub === 'note' || c.sub === 'check' || c.sub === 'prove' || c.sub === 'hand-over' || c.sub === 'receive' || c.sub === 'role') && !(await isEncryptedCase(c.target)) && (await hasEncryptedFiles(c.target))) {
      const text = m.cryptProblem('broken', m.caseMismatch);
      io.err(text);
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    }
    // Plain key shares must never land in a folder that a cloud service copies.
    const sharesOut = c.shares?.plainOut;
    if (sharesOut !== undefined && !options.allowSyncedFolder) {
      const synced = await findSyncService(sharesOut, homedir(), env);
      if (synced !== undefined) {
        const text = m.syncedFolder(synced.service, synced.where, true);
        io.err(text);
        emit('error', { code: 'usage', message: text });
        return EXIT.usage;
      }
    }
    /**
     * What: Stores the state of an encrypted case as confirmed on this
     *   device: after a key holder's step or after making a case it knows the
     *   fingerprint first-hand. Without "fingerprint" the one the case names
     *   is taken; a case that never had a signing key is not stored.
     * Why: The step is done by then. Whatever happens to the case's files
     *   afterwards (a stick pulled out) must not hide its result, so this
     *   says what it could not do and never fails.
     * Security/quality: Nothing is stored from a case.json or seal that
     *   cannot be read: a guessed state would later pass for the real one.
     */
    let notRemembered = false;
    const remember = async (dir: string, fingerprint: string | undefined, replace: boolean): Promise<void> => {
      try {
        const info = JSON.parse(await readPlainText(join(dir, 'case.json'))) as { caseId?: unknown; encrypted?: { signing?: SigningInfo } };
        const { caseId } = info;
        if (typeof caseId !== 'string' || caseId === '') throw new Error('case.json names no case');
        const print = fingerprint ?? (info.encrypted?.signing === undefined ? undefined : fingerprintOf(caseId, info.encrypted.signing));
        if (print === undefined) return;
        const lines = (await readFile(join(dir, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '');
        if (lines.length === 0) throw new Error('the seal has no line');
        const locations = [...new Set([resolve(dir), await realpath(dir).catch(() => resolve(dir))])];
        await writePin(caseId, locations, pinAt(print, lines, true), env, replace).catch((error: unknown) => {
          notRemembered = true;
          io.err(m.pinNotStored(pinFile(env), reason(error, '')));
        });
      } catch {
        notRemembered = true;
        io.err(m.stateNotRemembered(dir));
      }
    };
    const pinNote = (): { notRemembered?: true } => (notRemembered ? { notRemembered } : {});
    /** Shares of a case key as "k of n": sealed to holders and written out plainly together. */
    const sharesShown = (): string | undefined => (c.shares === undefined ? undefined : `${c.shares.k}/${c.shares.holders.length + (c.shares.plainCount ?? 0)} (${c.shares.variant})`);
    // Shown after every encryption: where plain shares went, a warning if
    // one folder holds enough of them to open the case, and a note when the
    // case's own recipient could not use Classic McEliece.
    const afterEncrypt = async (made: { plainShares?: readonly string[]; caseRecipientKind?: string; fingerprint?: string }, dir: string, replace: boolean): Promise<void> => {
      // The device that makes a case knows its fingerprint first-hand.
      if (made.fingerprint !== undefined) await remember(dir, made.fingerprint, replace);
      for (const f of made.plainShares ?? []) io.out(m.plainShareWritten(f));
      if (made.fingerprint !== undefined) io.out(m.caseFingerprint(made.fingerprint));
      if (c.shares !== undefined && (made.plainShares ?? []).length >= c.shares.k) io.err(m.sharesTogether(c.shares.k));
      if (made.caseRecipientKind === 'pq') io.err(m.caseRecipientPq);
    };
    const lists = options.trustedList ? indexLists : undefined;
    // What a stop signal leaves while a case is given its signing key is
    // written at once, as the process ends right after.
    const signHooks = (making: 'case' | 'key'): SignHooks => ({ ...hooks.sign, onStop: (what) => writeSync(2, `${m.signStopped(what, making, c.target)}\n`) });
    // A private folder with plain text that could not be removed: said at
    // once, so nothing that follows can hide it, and once more in the JSON.
    let plainLeft: string | undefined;
    const plainStays = (folder: string, error: unknown, stopped = false): void => {
      plainLeft = folder;
      const text = m.plainTextLeft(folder, (error as NodeJS.ErrnoException).code ?? reason(error, ''));
      if (stopped) writeSync(2, `${text}\n`);
      else io.err(text);
    };
    // Key shares found by a check that could not go on.
    let sharesSeen: ShareSearch | undefined;
    const plainNote = (): { plainTextLeft?: string } => (plainLeft === undefined ? {} : { plainTextLeft: plainLeft });
    const done = (r: { event: CaseEvent; stampedAt?: Date; stampFailed?: true; setAside?: readonly string[] }): void => {
      io.out(m.caseDone(r.event.action, r.event.seq, r.event.members, r.event.root));
      if (r.stampedAt !== undefined) io.out(m.caseStamped(r.event.seq, formatIsoWithOffset(r.stampedAt, localOffsetMinutes(r.stampedAt))));
      if (r.stampFailed === true) io.err(m.caseStampFailed(r.event.seq));
      emit('case', { action: r.event.action, seq: r.event.seq, members: r.event.members, root: r.event.root, sha256: r.event.sha256, ...(r.stampedAt === undefined ? {} : { stampedAt: formatIsoWithOffset(r.stampedAt, localOffsetMinutes(r.stampedAt)) }), ...(r.setAside === undefined ? {} : { setAside: r.setAside }), ...plainNote(), ...pinNote() });
    };
    try {
      if (c.sub === 'keygen') {
        const made = await makeKeyFiles(c.target, c.kind ?? 'pq+mce', env);
        io.out(m.caseKeyFilesWritten(c.target, made.publicFile, c.kind ?? 'pq+mce'));
        emit('case', { action: 'keygen', file: c.target, publicFile: made.publicFile, recipientId: made.id });
        return EXIT.ok;
      }
      // What this device knows about a case folder (see casesign.ts).
      // What this device knows about a case folder: the case it pinned
      // there, whether other cases were seen in that folder (by the path as
      // typed and as resolved, so a link cannot hide a swap), the fingerprint
      // to compare with, and the anchor key holders may trust (a fingerprint
      // the user gave or once confirmed, never a first-contact pin).
      const known = async (dir: string, tolerant: boolean): Promise<{ caseId: string; given?: string; pin?: Pin; otherCasesThere: boolean; expected?: string; anchor?: string; rolledBack: boolean }> => {
        const caseId = await readPlainText(join(dir, 'case.json')).then((t) => (JSON.parse(t) as { caseId?: string }).caseId ?? '', () => '');
        const locations = [...new Set([resolve(dir), await realpath(dir).catch(() => resolve(dir))])];
        const given = options.caseFingerprint === undefined ? undefined : normaliseFingerprint(options.caseFingerprint);
        let stored: Awaited<ReturnType<typeof readPin>> = { folderKnown: false, otherCasesThere: false };
        try {
          stored = await readPin(caseId, locations, env);
        } catch {
          // Damaged pin file: captures and checks stop; opening and
          // destroying go on with a warning (they must stay possible).
          if (!tolerant) throw new CryptError('pin-store', pinFile(env));
          io.err(m.pinFileDamaged(pinFile(env)));
        }
        // --replace-pin with a new fingerprint: the old pin and the folder
        // record no longer count; the new state is stored afterwards.
        const replacing = options.replacePin && given !== undefined && stored.pin !== undefined && stored.pin.fingerprint !== given;
        if (replacing || (options.replacePin && given !== undefined)) stored = { ...stored, otherCasesThere: false };
        const pin = replacing ? undefined : stored.pin;
        const sealLines = await sealLinesOf(dir);
        const expected = given ?? pin?.fingerprint;
        const anchor = given ?? (pin?.verified === true ? pin.fingerprint : undefined);
        return { caseId, ...(given === undefined ? {} : { given }), ...(pin === undefined ? {} : { pin }), otherCasesThere: stored.otherCasesThere, ...(expected === undefined ? {} : { expected }), ...(anchor === undefined ? {} : { anchor }), rolledBack: pin !== undefined && (given === undefined || given === pin.fingerprint) && !continuesPin(pin, sealLines) };
      };
      // Key holders never work on a case this device saw replaced or rolled
      // back; they confirm only what they can trust. Destroying only warns
      // about a roll-back (destroying the keys of a copy blesses nothing).
      const guarded = async (dir: string, tolerant = false): Promise<Awaited<ReturnType<typeof known>>> => {
        const k = await known(dir, tolerant);
        if (k.given === undefined && k.otherCasesThere) throw new CryptError('broken', m.caseReplacedAt);
        if (k.rolledBack && !tolerant) throw new CryptError('signature', 'rolled-back');
        if (k.rolledBack) io.err(m.openReplacedWarning);
        return k;
      };
      if (c.sub === 'check' && (await isEncryptedCase(c.target))) {
        // The fingerprint comes from the user or from this device's pin;
        // the pin also says which case this folder held and the last state.
        // A key holder's step that was cut short is finished first (only if
        // its signature covers it); the check then sees the case whole.
        const { seen, step, preliminary } = await lookTwice(
          c.target,
          async () => {
            try {
              const k = await known(c.target, false);
              return { k, r: await checkSeal(c.target, lists, k.expected) };
            } catch (error) {
              return { error };
            }
          },
          (x) => 'error' in x || ((x.r.ok || x.r.destroyed !== undefined) && !x.k.rolledBack),
        );
        // What became of the step is told even if the check cannot go on.
        if ('error' in seen) {
          tellStep(io, m, step, 'damaged');
          throw seen.error;
        }
        const { k, r } = seen;
        const sig = r.signature;
        const replaced = k.given === undefined && k.otherCasesThere;
        const rolled = k.rolledBack;
        tellStep(io, m, step, stateOf(r, rolled || replaced));
        const source = k.given !== undefined ? 'given' : k.pin === undefined ? 'none' : k.pin.verified ? 'pinned' : 'first-contact';
        if (sig?.state === 'valid') io.out(m.signatureValid(sig.fingerprint ?? '', sig.seq ?? 0, sig.unsignedCaptures ?? 0, source));
        else if (sig?.state === 'none') io.err(m.signatureNone(await beforeSigning(c.target), await inOldFormat(c.target).catch(() => false)));
        else if (sig?.problem !== undefined) io.err(m.signatureProblem(sig.problem, sig.detail));
        if (replaced) io.err(m.caseReplacedAt);
        if (rolled) io.err(m.signatureProblem('rolled-back', undefined));
        const ok = r.ok && !replaced && !rolled;
        if (ok) io.out(r.destroyed === undefined ? m.sealOk(r.members, r.events, r.root ?? '', r.stamps.valid) : m.sealDestroyed(r.destroyed.at, r.destroyed.stampedAt === undefined ? undefined : formatIsoWithOffset(r.destroyed.stampedAt, localOffsetMinutes(r.destroyed.stampedAt)), r.members));
        else {
          io.err(m.caseCheckBad);
          if (r.structuralOk !== true) io.err(m.caseCheckDetail('log', r.problem ?? `${r.stamps.invalid}`));
          if (r.destroyed?.unfinished === true) io.err(m.destroyUnfinished);
        }
        if (preliminary) io.err(m.checkPreliminary);
        if ((r.stamps.extraInvalid ?? 0) > 0) io.err(m.caseExtraInvalid(r.stamps.extraInvalid ?? 0));
        if ((r.stamps.chainInvalid ?? 0) > 0) io.err(m.caseChainStampsInvalid(r.stamps.chainInvalid ?? 0));
        if (r.acceptedDeviceFindings !== undefined) io.err(m.sealDeviceFindings(r.acceptedDeviceFindings));
        if (r.unlisted !== undefined) io.err(m.unlistedFiles(r.unlisted.join(', ')));
        const keyShares = await sharesToReport(c.target);
        for (const text of keyShares === undefined ? [] : m.caseKeyShares(keyShares)) io.err(text);
        if (ok && k.given !== undefined && sig?.state === 'valid' && sig.fingerprint === k.given) await remember(c.target, k.given, options.replacePin);
        emit('case', { action: 'check', encrypted: true, ...(r.destroyed === undefined ? {} : { destroyedAt: r.destroyed.at }), ...(sig === undefined ? {} : { signature: { state: sig.state, ...(sig.problem === undefined ? {} : { problem: sig.problem }), ...(sig.fingerprint === undefined ? {} : { fingerprint: sig.fingerprint }), ...(sig.seq === undefined ? {} : { seq: sig.seq, unsignedCaptures: sig.unsignedCaptures }), compared: source, pinContinues: !rolled, sameCaseAtFolder: !replaced } }), ok, members: r.members, events: r.events, ...(r.root === undefined ? {} : { root: r.root }), stamps: { valid: r.stamps.valid, invalid: r.stamps.invalid, ...(r.stamps.extraInvalid === undefined ? {} : { extraInvalid: r.stamps.extraInvalid }), ...(r.stamps.chainInvalid === undefined ? {} : { chainInvalid: r.stamps.chainInvalid }) }, ...(r.acceptedDeviceFindings === undefined ? {} : { acceptedDeviceFindings: r.acceptedDeviceFindings }), ...(r.unlisted === undefined ? {} : { unlisted: r.unlisted }), ...(keyShares === undefined ? {} : { keyShares }), ...pinNote() });
        return ok ? EXIT.ok : EXIT.someFailed;
      }
      // The other commands on an encrypted case finish a waiting step here,
      // before their own work, so the user learns what became of it.
      if (['open', 'sign', 'reseal', 'rekey', 'destroy', 'hand-over', 'receive', 'role', 'device'].includes(c.sub) && (await isEncryptedCase(c.target))) {
        const { seen, step, preliminary } = await lookTwice(c.target, () => checkSeal(c.target, lists), (x) => x.ok || x.destroyed !== undefined);
        // Finished or not, the step must not be called harmless in a case
        // that was rolled back or exchanged; the command itself refuses later.
        // If this device's memory cannot be used, the case counts as doubtful,
        // and what became of the step is told all the same.
        const doubtful = await known(c.target, false).then((k) => k.rolledBack || (k.given === undefined && k.otherCasesThere), () => true);
        tellStep(io, m, step, stateOf(seen, doubtful));
        if (preliminary) io.err(m.checkPreliminary);
      }
      // Secrets are read once, from references only, and never printed.
      const secret = async (ref: NonNullable<typeof c.passphrase>): Promise<string> => (await readSecret(ref, env)).value.trim();
      const recipientsOf = async (values: readonly string[]): Promise<PublicRecipient[]> => {
        const out: PublicRecipient[] = [];
        for (const v of values) {
          if (v.startsWith('age1')) {
            out.push(parseRecipient(v));
            continue;
          }
          const text = await readFile(resolveOutDir(v, process.cwd()), 'utf8');
          if (text.trim().startsWith('{')) out.push(parseRecipient(text));
          else for (const line of text.split('\n').map((l) => l.trim()).filter((l) => l.startsWith('age1'))) out.push(parseRecipient(line));
        }
        return out;
      };
      // Opening keys from references and key files: age identities, key
      // files with McEliece keys, or the case key itself.
      const openingOf = async (): Promise<Parameters<typeof openCase>[2]> => {
        const sets = [...(await Promise.all((c.identities ?? []).map(async (ref) => parseSecret(await secret(ref))))), ...(await Promise.all((c.keyFiles ?? []).map(async (f) => parseSecret(await readFile(f, 'utf8')))))];
        const all = joinKeys(...sets);
        return {
          identities: all.pqIdentities ?? [],
          mceSecretKeys: all.mceSecretKeys ?? [],
          ...(all.caseKey === undefined ? {} : { caseKeys: [all.caseKey] }),
          ...(c.passphrase === undefined ? {} : { passphrase: await secret(c.passphrase) }),
          shares: await Promise.all((c.shareFiles ?? []).map((f) => readFile(f, 'utf8'))),
          ...(c.ageIdentityFiles === undefined ? {} : { ageIdentityFiles: c.ageIdentityFiles }),
        };
      };
      // What the user chose for encrypting, with every key file and secret
      // read; asked for before any plain text is written.
      const encryptChoice = async (passphrase: typeof c.passphrase): Promise<EncryptOptions> => ({
        recipients: await recipientsOf(c.recipients ?? []),
        ...(passphrase === undefined ? {} : { passphrase: await secret(passphrase) }),
        ...(c.shares === undefined ? {} : { shares: { k: c.shares.k, holders: await recipientsOf(c.shares.holders), variant: c.shares.variant, ...(c.shares.plainCount === undefined ? {} : { plainCount: c.shares.plainCount }), ...(c.shares.plainOut === undefined ? {} : { plainOut: c.shares.plainOut }) } }),
      });
      // How an encrypted case is placed: what stays behind on a stop signal
      // is written straight to the error output, as the process ends then.
      const placing: PlaceOptions = {
        onStopLeft: (left) => writeSync(2, `${m.encryptLeft(left, true)}\n`),
        ...(hooks.moveFs === undefined ? {} : { fs: hooks.moveFs }),
        ...(hooks.pause === undefined ? {} : { pause: hooks.pause }),
      };
      /**
       * What: Runs a command that places an encrypted case; if it is stopped
       *   after the case is in place, the user is told what was made.
       * Why: The case and its key shares then stay, but neither the
       *   fingerprint nor the places of the shares were printed yet. The
       *   same holds for a failed run that could not take back everything:
       *   what stays is printed only after the plain text is removed.
       * Security/quality: Paths and the fingerprint only, never a share.
       *   Until the command has said it all itself the notice stays ready.
       *   For a rekeyed case it says what is new in the original, or that
       *   nobody looked again: the user must not delete it then.
       */
      const tellIfStopped = async (target: string, original: string | undefined, work: (placing: EncryptPlacing) => Promise<number>): Promise<number> => {
        let text: (() => string) | undefined;
        const forget = onSignal(() => {
          if (text !== undefined) writeSync(2, `${text()}\n`);
        });
        try {
          return await work({
            ...placing,
            onPlainLeft: plainStays,
            onLeft: (left) => {
              text = () => m.encryptLeft(left, true);
            },
            onPlaced: (made, after) => {
              text = () => {
                const now = original === undefined ? undefined : after?.();
                const said = m.caseDoneStopped({ target, ...made, rekeyed: original !== undefined, ...(original === undefined || now?.noted !== false ? {} : { withoutNote: original }) });
                if (original === undefined || now === undefined) return said;
                if (now.changed !== undefined) return `${said}\n${m.rekeyOriginalChanged(original, now.changed, now.fingerprint)}`;
                return now.compared ? said : `${said}\n${m.rekeyNotCompared(original)}`;
              };
            },
          });
        } finally {
          forget();
        }
      };
      if (c.sub === 'sign' && !(await isEncryptedCase(c.target)) && !(await hasEncryptedFiles(c.target))) {
        // A plain case: its own signing key (made on first use).
        if (c.signingPassphrase === undefined) throw new PlainSignError('no-key', c.target);
        await requireOcflCase(c.target);
        const r = await ocflSign(c.target, (await readSecret(c.signingPassphrase, env)).value, new Date(), env, signHooks('key'));
        io.out(m.plainSigned(r.fingerprint, r.seq, r.created));
        emit('case', { action: 'sign', fingerprint: r.fingerprint, seq: r.seq, newKey: r.created });
        return EXIT.ok;
      }
      if (c.sub === 'sign') {
        const k = await guarded(c.target);
        const r = await signCase(c.target, await openingOf(), lists, env, k.anchor, options.addSigningKey);
        io.out(m.caseSigned(r.fingerprint, r.newKey, r.confirmed.length));
        for (const x of r.confirmed) io.out(m.confirmedCapture(x.captureId, x.at, x.stamped));
        if (r.newKey) io.out(m.signedRecipients(r.recipients.join(', ')));
        await remember(c.target, r.fingerprint, options.replacePin || r.newKey);
        emit('case', { action: 'sign', fingerprint: r.fingerprint, seq: r.seq, newKey: r.newKey, confirmed: r.confirmed, ...pinNote() });
        return EXIT.ok;
      }
      if (c.sub === 'destroy') {
        const made = await singleStamper();
        if (typeof made === 'number') return made;
        const k = await guarded(c.target, true);
        const r = await destroyCase(c.target, await openingOf(), { confirm: c.confirm ?? '', ...(c.note === undefined ? {} : { note: c.note }), ...(made.stamper === undefined ? {} : { stamp: made.stamper }), ...(lists === undefined ? {} : { lists }), ...(k.anchor === undefined ? {} : { fingerprint: k.anchor }), forceUnsigned: options.forceUnsigned }, env);
        io.out(m.caseDestroyed(c.target, r.destroyed));
        if (r.unsigned !== undefined) io.err(m.destroyUnsigned(r.unsigned));
        if (r.stampedAt !== undefined) io.out(m.destroyStamped(formatIsoWithOffset(r.stampedAt, localOffsetMinutes(r.stampedAt))));
        if (r.stampFailed === true) io.err(m.destroyStampFailed);
        emit('case', { action: 'destroy', destroyed: r.destroyed, seq: r.seq, ...(r.resumed === true ? { resumed: true } : {}), ...(r.stampedAt === undefined ? {} : { stampedAt: formatIsoWithOffset(r.stampedAt, localOffsetMinutes(r.stampedAt)) }), ...(r.stampFailed === true ? { stampFailed: true } : {}) });
        return EXIT.ok;
      }
      if (c.sub === 'reseal') {
        const k = await guarded(c.target);
        const r = await resealCase(c.target, await openingOf(), lists, env, k.anchor);
        io.out(m.caseResealed(c.target, r.resealed));
        for (const x of r.confirmed) io.out(m.confirmedCapture(x.captureId, x.at, x.stamped));
        if (r.resealed > 0) await remember(c.target, undefined, options.replacePin);
        emit('case', { action: 'reseal', resealed: r.resealed, ...pinNote() });
        return EXIT.ok;
      }
      if (c.sub === 'rekey') {
        const target = c.args[0] as string;
        return await tellIfStopped(target, c.target, async (placed) => {
          const made = await rekeyCase(c.target, target, await openingOf(), await encryptChoice(c.newPassphrase), lists, env, (await guarded(c.target)).anchor, placed);
          // Said first, so a stop right after does not hide it.
          if (made.originalChanged !== undefined) io.err(m.rekeyOriginalChanged(c.target, made.originalChanged, made.originalFingerprint));
          if (made.notRecorded !== undefined) io.err(made.notRecorded.why === 'no-signing' ? m.rekeyOldNotRecorded : made.notRecorded.why === 'read-only' ? m.rekeyOldNotWritable(c.target, made.notRecorded.detail) : m.rekeyOldFailed(c.target, made.notRecorded.detail));
          await afterEncrypt(made, target, true);
          io.out(m.caseRekeyed(c.target, target, made.members, made.originalChanged === undefined));
          if (made.deviceFindings !== undefined) io.err(m.sealDeviceFindings(made.deviceFindings));
          // Both cases have one identifier, and the new one was just stored:
          // the old fingerprint must never replace it, whatever was asked.
          if (made.oldRecorded) await remember(c.target, undefined, false);
          io.out(m.rekeyNewFingerprint);
          emit('case', { action: 'rekey', members: made.members, root: made.root, files: made.files, ...(made.deviceFindings === undefined ? {} : { deviceFindings: made.deviceFindings }), ...(made.originalChanged === undefined ? {} : { originalChanged: made.originalChanged }), ...plainNote(), ...pinNote() });
          return made.originalChanged === undefined && plainLeft === undefined ? EXIT.ok : EXIT.someFailed;
        });
      }
      if (c.sub === 'encrypt' || c.sub === 'open') {
        if (c.sub === 'encrypt') {
          return await tellIfStopped(c.args[0] as string, undefined, async (placed) => {
            // The case is copied into a private temporary folder first, and
            // everything below reads only this copy: what is checked is what
            // is encrypted, whatever happens to the case meanwhile (see
            // casecopy.ts). The folder is removed afterwards, also on Ctrl+C.
            // The copy is checked in full (storage, case log, signatures and
            // statements, fingerprint). A case stored in OCFL is then written
            // out in the exchange layout, which leaves the signing key and
            // statements out, so what is wrong must be found before. Device
            // findings stop it unless the user accepts them on purpose (their
            // number then goes into the seal); device register lines the case
            // cannot confirm always stop it (see proveRegister). Key holders
            // who must move a case anyway use "case rekey", which counts the
            // findings in the new seal.
            const anchor = { ...(options.caseFingerprint === undefined ? {} : { caseFingerprint: options.caseFingerprint }), replacePin: options.replacePin === true };
            // A folder that is no whole case is named before anything is copied.
            await refuseEncrypted(c.target, 'encrypted');
            await readAnyCase(c.target);
            const choice: EncryptOptions = { ...(await encryptChoice(c.passphrase)), ...(c.despiteDeviceFindings === true ? { acceptDeviceFindings: true } : {}), ...anchor, originals: [c.target] };
            await checkEncryptable(c.args[0] as string, choice, env);
            const temporary = await mkdtemp(join(tmpdir(), 'ptp-case-')).catch((error: unknown) => Promise.reject(temporaryFolderError(error)));
            const forgetTemporary = removeOnSignal(temporary, (folder, error) => plainStays(folder, error, true));
            const copy = join(temporary, 'copy');
            // This device remembers the state only once the encrypted case is
            // done: a state that was refused must not count as the last one
            // seen, or the real case would look rolled back afterwards.
            let rememberState: (() => Promise<void>) | undefined;
            let made: Awaited<ReturnType<typeof encryptCase>>;
            try {
              const { ocfl } = await copyCase(c.target, copy, hooks.copyCreate);
              await hooks.pause?.('encrypt-copied');
              let source = copy;
              let proof: RegisterProof | undefined;
              try {
                // Both layouts: a case this device knows as signed must still
                // have that key and continue the state seen last, also when it
                // has no register lines and when the fingerprint is given.
                const state = await readAnyCase(copy);
                const pinBefore = await readPin(plainPinId(state.caseId), [], env).then((p) => p.pin, () => {
                  throw new CryptError('pin-store', pinFile(env));
                });
                rememberState = (await (ocfl ? guardOcflCase : guardPlainCase)(copy, { ...(options.caseFingerprint === undefined ? {} : { expectedFingerprint: options.caseFingerprint }), replacePin: options.replacePin, env, copyOf: c.target, compareOnly: true })).remember;
                if (ocfl) {
                  const pre = await checkAnyCase(copy, lists, options.caseFingerprint);
                  if (!pre.ok && onlyDeviceFindings(pre) && c.despiteDeviceFindings !== true) throw new CryptError('device-findings', (pre.devices?.problems ?? []).join('; '));
                  if (!pre.ok && !onlyDeviceFindings(pre)) throw new CaseError('not-intact', notIntactDetail(pre, m));
                  proof = await proveOcflRegister(copy, anchor, env);
                }
                // Only the fingerprint is known, no state: it cannot be told
                // whether this is an older version, so the user is shown what
                // to compare (last line, devices registered and revoked).
                if (options.caseFingerprint !== undefined && (pinBefore === undefined || pinBefore.fingerprint !== normaliseFingerprint(options.caseFingerprint))) io.err(stateToCompare(state.events, m));
                await hooks.pause?.('encrypt-checked');
                if (ocfl) {
                  source = join(temporary, 'case');
                  await materialiseCase(copy, source);
                }
              } catch (error) {
                // A write in the middle of the copying can tear it; the user is
                // then told to try again, not that the case is damaged. If the
                // case cannot be read now, the first error is the one to name.
                if (!(await isUnchanged(c.target, copy, ocfl).catch(() => true))) throw new CryptError('changed-meanwhile', c.target);
                throw isDriveFull(error) ? temporaryFolderError(error) : error;
              }
              await hooks.pause?.('encrypt-written');
              if (!(await isUnchanged(c.target, copy, ocfl))) throw new CryptError('changed-meanwhile', c.target);
              await hooks.pause?.('encrypt-locking');
              made = await encryptCase(
                source,
                c.args[0] as string,
                choice,
                lists,
                env,
                proof,
                placed,
              );
            } catch (error) {
              // Messages name the user's case, not the temporary copy. The name
              // is put in by a function: as text, signs such as "$&" in it would
              // bring the temporary path back.
              if (error instanceof Error) for (const path of [copy, join(temporary, 'case')]) error.message = error.message.replaceAll(path, () => c.target);
              throw error;
            } finally {
              await removePlain(temporary, forgetTemporary, placed.onPlainLeft);
            }
            await rememberState?.().catch((error: unknown) => io.err(m.encryptPinNotStored(pinFile(env), reason(error, ''))));
            await afterEncrypt(made, c.args[0] as string, false);
            io.out(m.caseEncrypted(c.args[0] as string, made.members, made.files, sharesShown()));
            // Case reports are derived and not part of the encrypted case
            // (the selector list is); say so, so none is forgotten in plain.
            if ((await readdir(c.target)).some((n) => /^case-report_.*\.pdf$/u.test(n))) io.err(collectionMessages(options.locale).encryptKeepsReports);
            emit('case', { action: 'encrypt', members: made.members, root: made.root, files: made.files, ...plainNote(), ...pinNote() });
            return plainLeft === undefined ? EXIT.ok : EXIT.someFailed;
          });
        }
        // The opening is recorded in the case first (see openAndRecord);
        // where it cannot be, the user is told so.
        const anchor = await known(c.target, true).then((k) => {
          if (k.rolledBack || (k.given === undefined && k.otherCasesThere)) io.err(m.openReplacedWarning);
          return k.anchor;
        });
        // The opened copy is made in the exchange layout in a private
        // temporary folder and then taken into a new case stored in OCFL at
        // the target; the temporary folder is removed afterwards.
        // The target is claimed (checked, made, marked) before the opening
        // is recorded, so a target that cannot take the copy (another run,
        // no permission) leaves no record of an opening.
        const finalTarget = c.args[0] as string;
        // Whether the opening was recorded and the copy is done, for the
        // notice on a stop signal or a failure after the record.
        let recording = false;
        let recordedEvents: readonly CaseEvent[] | undefined;
        let copied = false;
        let sharesInCopy: ShareSearch | undefined;
        // On a stop signal no reason follows, so the last line says only
        // that the run was stopped; on a failure the reason is printed next.
        const noCopyLines = (stopped = false): string[] => (recordedEvents === undefined ? [m.caseOpenMaybeRecorded(c.target)] : [...recordedEvents.map((e) => m.caseOpenRecorded(e.action, e.seq)), stopped ? m.caseOpenStoppedNoCopy(finalTarget) : m.caseOpenNoCopy(finalTarget)]);
        // Registered first, so it runs first on a signal: written straight
        // to the error output, as the process ends right after.
        const forgetNotice = onSignal(() => {
          if (recording && !copied) writeSync(2, `${noCopyLines(true).join('\n')}\n`);
        });
        let opened: Awaited<ReturnType<typeof openAndRecord>>;
        try {
          // The signal step is in place before the marker is written and
          // learns of the claim the moment the marker exists.
          let claimed: Awaited<ReturnType<typeof claimCaseTarget>> | undefined;
          let forgetClaim = onSignal(() => {
            if (claimed === undefined) return;
            try {
              releaseCaseTargetSync(claimed, hooks.moveFs);
            } catch {
              // The user is told so, and how the marker stands.
              stopLeft(claimed.target, [], true, keepMarker(claimed.target, hooks.moveFs));
            }
          });
          const claim = await claimCaseTarget(resolve(finalTarget), hooks.moveFs, (c) => {
            claimed = c;
          }).catch((error: unknown) => {
            forgetClaim();
            throw error;
          });
          const openTmp = await mkdtemp(join(tmpdir(), 'ptp-case-'));
          const forgetOpen = removeOnSignal(openTmp);
          try {
            await hooks.pause?.('open-claimed');
            try {
              recording = true;
              await hooks.pause?.('open-recording');
              opened = await openAndRecord(
                c.target,
                join(openTmp, 'case'),
                {
                  ...(await (async () => {
                    // Secrets from references and key files: age identities,
                    // key files with McEliece keys, or the case key itself.
                    const sets = [...(await Promise.all((c.identities ?? []).map(async (ref) => parseSecret(await secret(ref))))), ...(await Promise.all((c.keyFiles ?? []).map(async (f) => parseSecret(await readFile(f, 'utf8')))))];
                    const all = joinKeys(...sets);
                    return { identities: all.pqIdentities ?? [], mceSecretKeys: all.mceSecretKeys ?? [], ...(all.caseKey === undefined ? {} : { caseKeys: [all.caseKey] }) };
                  })()),
                  ...(c.passphrase === undefined ? {} : { passphrase: await secret(c.passphrase) }),
                  shares: await Promise.all((c.shareFiles ?? []).map((f) => readFile(f, 'utf8'))),
                  ...(c.ageIdentityFiles === undefined ? {} : { ageIdentityFiles: c.ageIdentityFiles }),
                },
                lists,
                {
                  ...(anchor === undefined ? {} : { fingerprint: anchor }),
                  ...(c.location === undefined ? {} : { location: c.location }),
                  ...(c.actor === undefined ? {} : { actor: c.actor }),
                  ...(c.performerRole === undefined ? {} : { performerRole: c.performerRole }),
                  onRecorded: (events) => {
                    recordedEvents = events;
                  },
                },
                env,
              );
              // A case that cannot take the record is opened without one
              // (and says so below): no notice of a record then.
              if (opened.recorded === undefined) recording = false;
              await hooks.pause?.('open-recorded');
            } catch (error) {
              // Not opened (wrong key, the case changed, no space for the
              // decrypted copy, …): the target is given back as it was. If
              // the opening was already recorded, the user is told so, and
              // a system error is named as such, not as the case's.
              await releaseCaseTarget(claim, hooks.moveFs).catch(() => undefined);
              if (recordedEvents === undefined) throw error;
              for (const line of noCopyLines()) io.err(line);
              throw moveFailedError(error, openTmp);
            }
            // The move owns the claim from here and gives it back on
            // failure and on a stop signal; its own signal step releases
            // the marker last, so this one goes first.
            forgetClaim();
            forgetClaim = () => undefined;
            try {
              const placedCopy = await importLegacyCase(join(openTmp, 'case'), finalTarget, { allowKeyShares: true, ...(lists === undefined ? {} : { lists }), env, claimed: claim, onStopLeft: stopLeft, ...(hooks.moveFs === undefined ? {} : { fs: hooks.moveFs }) });
              copied = true;
              sharesInCopy = placedCopy.keyShares;
            } catch (error) {
              // The opening stays recorded (the case was decrypted, if only
              // into the private temporary folder), but no copy was made:
              // say both, so the log entry is not taken for a copy.
              if (opened.recorded !== undefined) for (const line of noCopyLines()) io.err(line);
              throw error;
            }
          } finally {
            await rm(openTmp, { recursive: true, force: true });
            forgetOpen();
            forgetClaim();
          }
        } finally {
          forgetNotice();
        }
        for (const e of opened.recorded ?? []) io.out(m.caseOpenRecorded(e.action, e.seq));
        // The copy is done: nothing is read from the case any more to choose
        // the text, as a case gone meanwhile must not hide what was opened.
        if (opened.notRecorded !== undefined) io.err(m.caseOpenNotRecorded(opened.notRecorded, opened.notRecorded.startsWith('old-format:')));
        else if (options.timestamp) io.out(m.caseEventNotStamped);
        if (opened.recorded !== undefined) await remember(c.target, undefined, options.replacePin);
        io.out(m.caseOpenedPlain(c.args[0] as string, opened.members));
        if (opened.signatureProblem !== undefined) io.err(m.openSignatureWarning(opened.signatureProblem));
        for (const p of opened.deviceProblems ?? []) io.err(m.caseDeviceProblem(p));
        if (sharesInCopy !== undefined) io.err(m.openedKeyShares(sharesInCopy));
        emit('case', { action: 'open', members: opened.members, root: opened.root, ...(opened.recorded === undefined ? {} : { recorded: opened.recorded.map((e) => ({ action: e.action, seq: e.seq, sha256: e.sha256 })) }), ...(opened.notRecorded === undefined ? {} : { notRecorded: opened.notRecorded }), ...(sharesInCopy === undefined ? {} : { keyShares: sharesInCopy }), ...pinNote() });
        return EXIT.ok;
      }
      if (c.sub === 'migrate') {
        // An older case (folder layout) is copied into a new case stored in
        // OCFL; the old folder stays until the user removes it.
        await refuseEncrypted(c.target, 'move-encrypted');
        const passphrase = c.signingPassphrase === undefined ? undefined : (await readSecret(c.signingPassphrase, env)).value;
        const r = await importLegacyCase(c.target, c.args[0] as string, { ...(lists === undefined ? {} : { lists }), ...(passphrase === undefined ? {} : { signingPassphrase: passphrase }), env, note: 'Moved into OCFL storage (case migrate)', onStopLeft: stopLeft, ...(hooks.moveFs === undefined ? {} : { fs: hooks.moveFs }) });
        io.out(m.caseMigrated(c.target, c.args[0] as string, r.members, r.events));
        if (r.setAside.length > 0) io.err(m.chainLeftoversSetAside(r.setAside));
        if (r.fingerprint !== undefined) io.out(m.plainSigned(r.fingerprint, r.events, false));
        emit('case', { action: 'migrate', members: r.members, events: r.events, ...(r.setAside.length === 0 ? {} : { setAside: r.setAside }), ...(r.fingerprint === undefined ? {} : { fingerprint: r.fingerprint }) });
        return EXIT.ok;
      }
      if (c.sub === 'check') {
        const r = await checkAnyCase(c.target, lists, options.caseFingerprint).catch(async (error: unknown) => {
          // Shares open another case, whatever stops the check of this one.
          sharesSeen = (await sharesOfUnread(c.target).catch(() => ({ keyShares: undefined }))).keyShares;
          for (const text of sharesSeen === undefined ? [] : m.caseKeyShares(sharesSeen)) io.err(text);
          throw error;
        });
        // Compared with what this device remembers, without storing
        // anything. A case that cannot be read has failed already.
        const remembered = r.notReal !== undefined && r.restUnchecked === true ? undefined : await comparePin(c.target, { ...(options.caseFingerprint === undefined ? {} : { expectedFingerprint: options.caseFingerprint }), replacePin: options.replacePin, env }).catch((error: unknown) => {
          if (r.ok) throw error;
          return undefined;
        });
        const ok = r.ok && remembered !== 'rolled-back' && remembered !== 'other-fingerprint';
        if (ok) io.out(m.caseCheckOk(r.members, r.events, r.root ?? '', r.stamps.valid));
        else {
          io.err(m.caseCheckBad);
          if (r.incomplete === true) io.err(`        ${m.caseProblem('incomplete', c.target)}`);
          else if (r.storageMissing !== undefined) io.err(m.caseCheckDetail('storage', m.caseStorageMissing(r.storageMissing)));
          // A log that could not be read is named below, with all else that could not.
          else if (r.problem !== undefined && !(r.unreadable !== undefined && r.problem.startsWith('unreadable: '))) io.err(m.caseCheckDetail('log', r.problem));
          if (r.notReal !== undefined) io.err(`        ${m.caseProblem('not-real', r.notReal.join(', '))}`);
          if (r.unreadable !== undefined) io.err(`        ${m.caseProblem('unreadable', r.unreadable.join(', '))}`);
          for (const capture of r.partlyChecked ?? []) io.err(`        ${m.casePartlyChecked(capture)}`);
          for (const folder of r.newerSteps ?? []) io.err(`        ${m.caseProblem('newer-steps', folder)}`);
          if (r.restUnchecked === true) io.err(`        ${m.caseRestUnchecked}`);
          if (r.logMissing === true) io.err(`        ${m.caseLogMissing}`);
          for (const detail of r.damagedStep ?? []) io.err(`        ${m.caseProblem('step-damaged', detail)}`);
          for (const id of r.filesLost ?? []) io.err(`        ${m.caseFilesLost(id)}`);
          for (const f of r.missing) io.err(m.caseCheckDetail('missing', f));
          for (const f of r.unlisted) io.err(m.caseCheckDetail('unlisted', f));
          for (const f of r.changed) io.err(m.caseCheckDetail('changed', f));
          for (const f of r.invalid) io.err(m.caseCheckDetail('invalid', f));
          if (r.stamps.invalid > 0) io.err(m.caseCheckDetail('stamps', String(r.stamps.invalid)));
          for (const f of r.custodyMismatch ?? []) io.err(m.caseCheckDetail('custody', f));
          // Root findings first; files this tool would not have written and
          // files for lines that do not exist get their own words.
          const named = (r.storage?.strange?.length ?? 0) + (r.storage?.orphans?.length ?? 0);
          const said = new Set((r.unreadable ?? []).map((path) => new UnreadableError(path).message));
          for (const p of (r.storage?.problems ?? []).slice(0, Math.max(0, (r.storage?.problems.length ?? 0) - named))) if (!said.has(p)) io.err(m.caseCheckDetail('storage', p));
          for (const p of r.storage?.strange ?? []) io.err(m.caseCheckDetail('strange', p));
          for (const p of r.storage?.orphans ?? []) io.err(m.caseCheckDetail('orphan', p));
        }
        const signFirst = r.signatures?.canFinish === true;
        const notInLog = new Set([...r.unlisted.map((id) => id.replace(/^urn:uuid:/u, '')), ...(r.begunIn ?? []).flatMap((s) => (s.part === 'capture' && s.empty === undefined ? [s.captureId] : []))]);
        for (const step of r.begunIn ?? []) io.err(m.caseBegun(step, { signFirst, several: notInLog.size > 1 }));
        if (r.signingKeyFolderLinked === true) io.err(m.caseSigningKeyLinked);
        if (r.signingKeyFile !== undefined) io.err(m.caseSigningKeyFile(r.signingKeyFile, ok));
        for (const text of r.keyShares === undefined ? [] : m.caseKeyShares(r.keyShares)) io.err(text);
        if (remembered === 'rolled-back' || remembered === 'other-fingerprint') io.err(m.caseNotRemembered(remembered));
        else if (remembered === 'no-key') io.err(m.caseKeyMissing);
        else if (remembered === 'unreadable') io.err(m.casePinsUnreadable(pinFile(env)));
        // Without any event there is no last line to compare.
        else if (remembered === 'none' && r.logMissing !== true) io.out(stateToCompare((await readAnyCase(c.target, { evenNotReal: true })).events, m));
        if ((r.stamps.extraInvalid ?? 0) > 0) io.err(m.caseExtraInvalid(r.stamps.extraInvalid ?? 0));
        if ((r.stamps.chainInvalid ?? 0) > 0) io.err(m.caseChainStampsInvalid(r.stamps.chainInvalid ?? 0));
        if ((r.openHandovers ?? []).length > 0) io.out(m.caseOpenHandovers(r.openHandovers ?? []));
        for (const h of r.roleHints ?? []) io.out(m.caseRoleHint(h.source === 'case' ? undefined : h.captureId, h.seq, h.kind, h.actor ?? '', h.performerRole ?? ''));
        if ((r.roleHints ?? []).length > 0) io.out(m.caseRolesNote);
        // Without a valid statement there is no event it is valid up to. With a
        // newer one that was not read, advice to sign again would be wrong.
        if (r.signatures?.fingerprint !== undefined && r.signatures.signedUpTo > 0 && r.signatures.newerUnread === undefined) io.out(m.caseSignatures(r.signatures.fingerprint, r.signatures.signedUpTo, r.signatures.unsignedAfter));
        for (const p of r.signatures?.problems ?? []) io.err(m.caseSignatureProblem(p));
        if (signFirst) io.err(`        ${m.caseSignFirst}`);
        if (r.signatures?.unconfirmedRegister !== undefined) io.out(m.caseRegisterUnconfirmed(r.signatures.unconfirmedRegister));
        if ((r.signatures?.leftovers ?? 0) > 0) io.out(m.caseSignatureLeftovers(r.signatures?.leftovers ?? 0));
        if (r.fingerprintMismatch !== undefined) io.err(m.caseFingerprintMismatch(r.fingerprintMismatch.expected, r.fingerprintMismatch.found));
        if (r.devices !== undefined) {
          io.out(m.caseDevices(r.devices.registered, r.devices.revoked, r.devices.signedLines));
          for (const u of r.devices.unregistered) io.out(m.caseDeviceUnregistered(u.deviceId, u.fingerprint));
          for (const p of r.devices.problems) io.err(m.caseDeviceProblem(p));
        }
        emit('case', {
          action: 'check',
          ok,
          ...(remembered === undefined ? {} : { remembered }),
          ...(r.incomplete === true ? { incomplete: true } : {}),
          ...(r.problem === undefined ? {} : { problem: r.problem }),
          ...(r.notReal === undefined ? {} : { notReal: r.notReal }),
          ...(r.storageMissing === undefined ? {} : { storageMissing: r.storageMissing }),
          members: r.members,
          events: r.events,
          ...(r.root === undefined ? {} : { root: r.root }),
          missing: r.missing,
          unlisted: r.unlisted,
          changed: r.changed,
          invalid: r.invalid,
          stamps: { valid: r.stamps.valid, invalid: r.stamps.invalid, ...(r.stamps.extraInvalid === undefined ? {} : { extraInvalid: r.stamps.extraInvalid }), ...(r.stamps.chainInvalid === undefined ? {} : { chainInvalid: r.stamps.chainInvalid }) },
          ...(r.storage === undefined ? {} : { storage: { objects: r.storage.objects, problems: r.storage.problems, ...(r.storage.strange === undefined ? {} : { strange: r.storage.strange }), ...(r.storage.orphans === undefined ? {} : { orphans: r.storage.orphans }) } }),
          ...(r.custodyMismatch === undefined ? {} : { custodyMismatch: r.custodyMismatch }),
          ...(r.openHandovers === undefined ? {} : { openHandovers: r.openHandovers }),
          ...(r.roleHints === undefined ? {} : { roleHints: r.roleHints }),
          ...(r.devices === undefined ? {} : { devices: r.devices }),
          ...(r.signatures === undefined ? {} : { signatures: r.signatures }),
          ...(r.logMissing === undefined ? {} : { logMissing: r.logMissing }),
          ...(r.begunIn === undefined ? {} : { begunStep: true, begunIn: r.begunIn }),
          ...(r.damagedStep === undefined ? {} : { damagedStep: r.damagedStep }),
          ...(r.filesLost === undefined ? {} : { filesLost: r.filesLost }),
          ...(r.unreadable === undefined ? {} : { unreadable: r.unreadable }),
          ...(r.partlyChecked === undefined ? {} : { partlyChecked: r.partlyChecked }),
          ...(r.newerSteps === undefined ? {} : { newerSteps: r.newerSteps }),
          ...(r.restUnchecked === undefined ? {} : { restUnchecked: true }),
          ...(r.signingKeyFile === undefined ? {} : { signingKeyFile: r.signingKeyFile }),
          ...(r.signingKeyFolderLinked === undefined ? {} : { signingKeyFolderLinked: r.signingKeyFolderLinked }),
          ...(r.keyShares === undefined ? {} : { keyShares: r.keyShares }),
        });
        return ok ? EXIT.ok : EXIT.someFailed;
      }
      if (c.sub === 'prove') {
        // The proof goes to standard output, ready to be saved to a file.
        const proof = await proveAnyCase(c.target, c.args[0] as string, c.event);
        streams.out(JSON.stringify(proof, null, 2));
        return EXIT.ok;
      }
      if (c.sub === 'verify-proof') {
        const proof = JSON.parse(await readFile(c.target, 'utf8')) as CaseProof;
        const r = await checkProof(proof, c.args[0], lists);
        if (r.ok) io.out(m.proofOk(proof.captureId, proof.size, r.stampedAt === undefined ? undefined : formatIsoWithOffset(r.stampedAt, localOffsetMinutes(r.stampedAt)), r.manifest));
        else io.err(m.proofBad(r.problem, r.detail));
        emit('case', { action: 'verify-proof', ok: r.ok, captureId: proof.captureId, ...(r.problem === undefined ? {} : { problem: r.problem }) });
        return r.ok ? EXIT.ok : EXIT.someFailed;
      }
      const made = await singleStamper();
      if (typeof made === 'number') return made;
      const stamp = made.stamper;
      const who = { ...(c.actor === undefined ? {} : { actor: c.actor }), ...(c.performerRole === undefined ? {} : { performerRole: c.performerRole }) };
      // A device record file as "device export" writes it; anything else is
      // refused before a key is opened.
      const deviceRecordFile = async (file: string): Promise<DeviceRecord> => {
        const text = await readFile(file, 'utf8').catch(() => undefined);
        let record: unknown;
        try {
          record = text === undefined ? undefined : JSON.parse(text);
        } catch {
          record = undefined;
        }
        if (record === undefined || deviceRecordProblem(record) !== undefined) throw new DeviceError('bad-file', file);
        return record as DeviceRecord;
      };
      if (c.sub === 'init') {
        const lockIt = (c.recipients ?? []).length > 0 || c.passphrase !== undefined || c.shares !== undefined;
        if (!lockIt) {
          const signingPassphrase = c.signingPassphrase === undefined ? undefined : (await readSecret(c.signingPassphrase, env)).value;
          const r = await initOcflCase(c.target, { env, ...who, ...(c.title === undefined ? {} : { title: c.title }), ...(stamp === undefined ? {} : { stamp }), ...(signingPassphrase === undefined ? {} : { signingPassphrase, signHooks: signHooks('case') }) });
          io.out(m.caseOpened(c.target, r.caseId));
          done(r);
          if (r.fingerprint !== undefined) io.out(m.plainSigned(r.fingerprint, 1, true));
          return EXIT.ok;
        }
        // An encrypted case has its own signing key (made with it).
        if (c.signingPassphrase !== undefined) throw new PlainSignError('has-key', c.target);
        // An encrypted case is opened in a private temporary folder, locked
        // into the target and the plain start removed: the title never
        // stays in plain text.
        const choice = await encryptChoice(c.passphrase);
        await checkEncryptable(c.target, choice, env);
        return await tellIfStopped(c.target, undefined, async (placed) => {
          const staging = await mkdtemp(join(tmpdir(), 'ptp-case-'));
          const forget = removeOnSignal(staging, (folder, error) => plainStays(folder, error, true));
          let r: Awaited<ReturnType<typeof initCase>>;
          let made: Awaited<ReturnType<typeof encryptCase>>;
          try {
            r = await initCase(join(staging, 'case'), { ...who, ...(c.title === undefined ? {} : { title: c.title }), ...(stamp === undefined ? {} : { stamp }) });
            made = await encryptCase(join(staging, 'case'), c.target, choice, lists, env, undefined, placed);
          } finally {
            await removePlain(staging, forget, placed.onPlainLeft);
          }
          await afterEncrypt(made, c.target, false);
          io.out(m.caseOpened(c.target, r.caseId));
          io.out(m.caseEncrypted(c.target, made.members, made.files, sharesShown()));
          done(r);
          return plainLeft === undefined ? EXIT.ok : EXIT.someFailed;
        });
      }
      if (c.sub === 'add') {
        // An encrypted case takes new captures only as they are made
        // (--case when saving), locked at once; copying a finished folder
        // in would need the plain case. Said plainly instead of a broken log.
        if (await isEncryptedCase(c.target)) {
          io.err(m.caseAddEncrypted);
          emit('error', { code: 'usage', message: m.caseAddEncrypted });
          return EXIT.usage;
        }
        for (const capture of c.args) {
          await requireOcflCase(c.target);
          const r = await importCapture(c.target, capture, { copied: true, ...who, ...(c.note === undefined ? {} : { note: c.note }), ...(stamp === undefined ? {} : { stamp }), ...(lists === undefined ? {} : { lists }), ...(c.withPrivateRecord === true ? { withPrivateRecord: true } : {}) });
          // The private record stays where it is unless asked for: an
          // unencrypted case is handed on as it is.
          if (r.privateRecordLeft === true) io.err(m.casePrivateRecordLeft(basename(capture)));
          if (r.chainNotContinued !== undefined) (r.chainNotContinued === 'broken' ? io.err : io.out)(m.caseChainNotContinued(basename(capture), r.chainNotContinued));
          if (r.copiedStampFailed !== undefined) io.err(m.custodyStampFailed(r.copiedStampFailed));
          if (r.setAside !== undefined) io.err(m.chainLeftoversSetAside(r.setAside));
          done(r);
        }
        return EXIT.ok;
      }
      // Encrypted cases: hand-over, receipt, roles and the device register
      // are key holders' steps, signed with the case's own signing key
      // (see recordUnlocked); the keys are given as for "case sign".
      const encrypted = (c.sub === 'device' || c.sub === 'hand-over' || c.sub === 'receive' || c.sub === 'role') && (await isEncryptedCase(c.target));
      if (encrypted) {
        if (c.signingPassphrase !== undefined) throw new PlainSignError('has-key', c.target);
        const k = await guarded(c.target);
        const common = { ...(lists === undefined ? {} : { lists }), ...(k.anchor === undefined ? {} : { fingerprint: k.anchor }) };
        let r: { event: CaseEvent; fingerprint?: string };
        if (c.sub === 'device') {
          const d = c.device as NonNullable<typeof c.device>;
          if (d.action === 'add') {
            const record = await deviceRecordFile(d.file);
            const made = await encryptedCaseDevice(c.target, await openingOf(), 'add', { ...who, ...common, record, kinds: d.kinds, ...(d.label === undefined ? {} : { label: d.label }), ...(c.to === undefined ? {} : { person: c.to }), ...(c.confirm === undefined ? {} : { confirm: c.confirm }), ...(c.note === undefined ? {} : { note: c.note }) }, env);
            await remember(c.target, undefined, options.replacePin);
            done(made);
            io.out(m.caseDeviceAdded(made.event.seq, made.fingerprint ?? ''));
            r = made;
          } else {
            r = await encryptedCaseDevice(c.target, await openingOf(), 'revoke', { ...who, ...common, deviceId: d.deviceId, reason: d.reason, ...(c.note === undefined ? {} : { note: c.note }) }, env);
            await remember(c.target, undefined, options.replacePin);
            done(r);
            io.out(m.caseDeviceRevoked(r.event.seq, d.deviceId));
          }
        } else {
          const action = c.sub === 'hand-over' ? 'handed-over' : c.sub === 'receive' ? 'received' : c.revoke === true ? 'role-revoked' : 'role-assigned';
          r = await encryptedCaseTransfer(c.target, await openingOf(), action, {
            ...who,
            ...common,
            ...(c.note === undefined ? {} : { note: c.note }),
            ...(c.to === undefined ? {} : { target: c.to }),
            ...(c.location === undefined ? {} : { location: c.location }),
            ...(c.event === undefined ? {} : { answers: c.event }),
          }, env);
          await remember(c.target, undefined, options.replacePin);
          done(r);
        }
        // Key-holder lines of an encrypted case get no time-stamp of their
        // own yet; the user is told, so nobody relies on one.
        if (stamp !== undefined) io.out(m.caseEventNotStamped);
        return EXIT.ok;
      }
      if (c.sub === 'device') {
        const d = c.device as NonNullable<typeof c.device>;
        // A plain case: its own signing key, opened with its passphrase.
        if (c.signingPassphrase === undefined) {
          io.err(m.caseDeviceNeedsPassphrase);
          emit('error', { code: 'usage', message: m.caseDeviceNeedsPassphrase });
          return EXIT.usage;
        }
        const passphrase = (await readSecret(c.signingPassphrase, env)).value;
        if (d.action === 'add') {
          const record = await deviceRecordFile(d.file);
          await requireOcflCase(c.target);
          const r = await ocflDevice(c.target, 'add', { ...who, env, passphrase, record, kinds: d.kinds, ...(d.label === undefined ? {} : { label: d.label }), ...(c.to === undefined ? {} : { person: c.to }), ...(c.confirm === undefined ? {} : { confirm: c.confirm }), ...(c.note === undefined ? {} : { note: c.note }), ...(stamp === undefined ? {} : { stamp }) });
          done(r);
          io.out(m.caseDeviceAdded(r.event.seq, r.fingerprint ?? ''));
          if (r.pinFailed !== undefined) io.err(m.casePinNotStored(pinFile(env), r.pinFailed));
          return EXIT.ok;
        }
        await requireOcflCase(c.target);
        const r = await ocflDevice(c.target, 'revoke', { ...who, env, passphrase, deviceId: d.deviceId, reason: d.reason, ...(c.note === undefined ? {} : { note: c.note }), ...(stamp === undefined ? {} : { stamp }) });
        done(r);
        io.out(m.caseDeviceRevoked(r.event.seq, d.deviceId));
        if (r.pinFailed !== undefined) io.err(m.casePinNotStored(pinFile(env), r.pinFailed));
        return EXIT.ok;
      }
      if (c.sub === 'hand-over' || c.sub === 'receive' || c.sub === 'role') {
        // Hand-over, receipt and roles of a plain case.
        const action = c.sub === 'hand-over' ? 'handed-over' : c.sub === 'receive' ? 'received' : c.revoke === true ? 'role-revoked' : 'role-assigned';
        await requireOcflCase(c.target);
        done(
          await ocflTransfer(c.target, action, {
            ...who,
            ...(c.note === undefined ? {} : { note: c.note }),
            ...(c.to === undefined ? {} : { target: c.to }),
            ...(c.location === undefined ? {} : { location: c.location }),
            ...(c.event === undefined ? {} : { answers: c.event }),
            ...(stamp === undefined ? {} : { stamp }),
          }),
        );
        return EXIT.ok;
      }
      await requireOcflCase(c.target);
      done(await ocflRemoveOrNote(c.target, c.sub === 'remove' ? 'removed' : 'note', { ...who, ...(c.args[0] === undefined ? {} : { which: c.args[0] }), ...(c.note === undefined ? {} : { note: c.note }), ...(stamp === undefined ? {} : { stamp }) }));
      return EXIT.ok;
    } catch (error) {
      const encrypting = c.sub === 'init' || c.sub === 'encrypt' || c.sub === 'rekey';
      const text =
        error instanceof CaseError
          ? encrypting && error.leftOver !== undefined
            ? m.encryptLeft(error.leftOver, false)
            : encrypting && error.reason === 'move-failed'
              ? m.encryptNotPlaced(error.message)
              : (caseText(m, error) as string)
          : error instanceof CryptError
            ? m.cryptProblem(error.reason, error.message)
            : error instanceof KeyError
              ? m.keyProblem(error.reason, error.message)
            : error instanceof SecretError
              ? m.secretProblem(error.reason, error.message)
            : error instanceof PlainSignError
              ? m.plainSignProblem(error.reason, error.message)
            : error instanceof DeviceError
              ? m.deviceProblem(error.reason, error.message)
              : (caseText(m, error) ?? m.cannotRead(c.target, reason(error, '')));
      io.err(text);
      emit('error', { code: 'usage', message: text, ...plainNote(), ...(sharesSeen === undefined ? {} : { keyShares: sharesSeen }) });
      return EXIT.usage;
    }
  }
  if (options.command === 'custody') {
    const target = resolveOutDir(options.input ?? '', process.cwd());
    const request = options.custody as NonNullable<typeof options.custody>;
    try {
      if (request.mode === 'list') {
        const listed = await listCustody(target);
        io.out(m.custodyListHeader(listed.file));
        for (const row of listed.rows) {
          const e = row.event;
          const who = [e.actor, e.performerRole === undefined ? undefined : `(${e.performerRole})`].filter((x) => x !== undefined).join(' ');
          const detail = [e.target === undefined ? undefined : `→ ${e.target}`, e.location === undefined ? undefined : `@ ${e.location}`, e.answers === undefined ? undefined : `↩ ${e.answers.seq}`, e.result, e.note].filter((x) => x !== undefined).join('; ');
          io.out(m.custodyListRow(e.seq, e.at, e.action, who, detail, row.stamps));
        }
        if (listed.open.length > 0) io.out(m.custodyOpen(listed.open));
        emit('custody-list', { file: listed.file, events: listed.rows.map((r) => ({ ...r.event, stamps: r.stamps })), openHandovers: listed.open });
        return EXIT.ok;
      }
      // New lines are time-stamped like the manifest (same authority, same
      // log-in), unless time-stamps are switched off.
      const made = await singleStamper();
      if (typeof made === 'number') return made;
      const stamper = made.stamper;
      if (request.mode === 'stamp-missing') {
        // A capture in an older case is not extended; the case is moved first.
        const older = await legacyCaseAround(target);
        if (older !== undefined) {
          const text = m.caseProblem('legacy', older);
          io.err(text);
          emit('error', { code: 'usage', message: text });
          return EXIT.usage;
        }
        if (stamper === undefined) {
          io.err(m.stampOff);
          return EXIT.usage;
        }
        const r = await stampMissing(target, stamper);
        (r.failed.length > 0 ? io.err : io.out)(m.stampMissingDone(r.stamped, r.failed));
        emit('custody-stamped', { stamped: r.stamped, failed: r.failed });
        return r.failed.length > 0 ? EXIT.someFailed : EXIT.ok;
      }
      const { mode: _mode, receipt, ...event } = request;
      // The receipt is checked before anything is written: it must be new
      // and must not land inside the capture or the case it describes.
      if (receipt !== undefined) {
        const inside = (dir: string): boolean => resolve(receipt).startsWith(`${resolve(dir)}/`) || resolve(receipt).startsWith(`${resolve(dir)}\\`);
        const exists = await stat(receipt).then(() => true, () => false);
        if (exists || inside(target) || ((await isAnyPlainCase(dirname(target))) && inside(dirname(target)))) {
          io.err(m.receiptRefused(receipt));
          emit('error', { code: 'usage', message: m.receiptRefused(receipt) });
          return EXIT.usage;
        }
      }
      // A capture inside an unencrypted case also moves the case log on.
      const side = dirname(target);
      const recordHead = (await isAnyPlainCase(side)) ? recordAnyChainHead : undefined;
      // The same checks as for a capture into the case: signatures, pin, and
      // no writing by a device the case revoked.
      if (recordHead !== undefined) {
        try {
          const guard = await guardAnyCase(side, { ...(options.caseFingerprint === undefined ? {} : { expectedFingerprint: options.caseFingerprint }), replacePin: options.replacePin, highRisk: options.profile === 'high-risk', env });
          if (guard.unregistered === true) io.err(m.deviceNotRegistered);
        } catch (error) {
          const text = caseText(m, error) ?? m.cannotRead(side, reason(error, ''));
          io.err(text);
          emit('error', { code: 'usage', message: text });
          return EXIT.usage;
        }
      }
      const added = await addCustodyEvent(target, { ...event, action: event.action as NonNullable<typeof event.action> }, new Date(), stamper, recordHead);
      io.out(m.custodyAdded(added.event.seq, added.event.action, added.file));
      if (added.stampedAt !== undefined) io.out(m.custodyStamped(added.event.seq, formatIsoWithOffset(added.stampedAt, localOffsetMinutes(added.stampedAt)), added.event.sha256));
      if (added.stampFailed === true) io.err(m.custodyStampFailed(added.event.seq));
      if (added.caseFailed !== undefined) io.err(m.custodyCaseFailed(added.caseFailed, added.caseMaybeSaved === true, added.caseFailedWhy));
      if (added.caseEvent !== undefined) {
        io.out(m.custodyCaseHead(added.caseEvent.seq));
        if (added.caseEvent.stampFailed === true) io.err(m.caseStampFailed(added.caseEvent.seq));
      }
      if (receipt !== undefined) {
        await writeReceipt(receipt, target, added.event.seq);
        io.out(m.receiptWritten(receipt));
      }
      emit('custody', {
        file: added.file,
        seq: added.event.seq,
        action: added.event.action,
        sha256: added.event.sha256,
        ...(added.stampedAt === undefined ? {} : { stampedAt: formatIsoWithOffset(added.stampedAt, localOffsetMinutes(added.stampedAt)) }),
        ...(added.caseEvent === undefined ? {} : { caseEvent: added.caseEvent.seq }),
        ...(receipt === undefined ? {} : { receipt }),
      });
      return EXIT.ok;
    } catch (error) {
      const text = error instanceof CustodyError ? m.custodyProblem(error.reason, error.message) : (caseText(m, error) ?? (error instanceof TypeError ? m.badAction : m.cannotRead(target, reason(error, ''))));
      io.err(text);
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    }
  }
  if (options.command === 'validate') {
    const target = resolveOutDir(options.input ?? options.outDir, process.cwd());
    let folders: Array<string | { readonly label: string; readonly source: CaptureSource }>;
    try {
      // In a case stored in OCFL the members are read from their objects
      // (the storage root itself is checked by "case check"). Nothing in a
      // case may lie behind a link, nor may a capture inside one.
      await refuseNotReal(target);
      await refuseNotReal(dirname(target));
      if (await isOcflCase(target)) {
        const state = await readAnyCase(target);
        const store = state.store as CaseStore;
        folders = await Promise.all(state.members.map(async (mem) => ({ label: join(target, mem.folder), source: await store.captureSource(mem) })));
      } else folders = await captureFolders(target);
    } catch (error) {
      const text = (error instanceof CaseError && error.reason === 'not-real' ? caseText(m, error) : undefined) ?? m.cannotRead(target, reason(error, ''));
      io.err(text);
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    }
    if (folders.length === 0) {
      io.err(m.noFolders(target));
      emit('error', { code: 'usage', message: m.noFolders(target) });
      return EXIT.usage;
    }
    const checker = options.pdfaCheck === 'off' ? undefined : await findValidator(options.pdfaCheck, pdfStays);
    const withPdfA = checker !== undefined && checker.kind !== 'none';
    if (!withPdfA) io.out(options.pdfaCheck === 'off' ? m.checkOff : m.checkMissing);
    io.out(m.validating(folders.length, withPdfA));
    let good = 0;
    for (const folder of folders) {
      const r = await checkFolder(folder, withPdfA ? checker : undefined, options.trustedList ? indexLists : undefined);
      const stampedAt = r.timestamp.genTime === undefined ? undefined : formatIsoWithOffset(r.timestamp.genTime, localOffsetMinutes(r.timestamp.genTime));
      if (r.ok) {
        good += 1;
        io.out(m.folderOk(r.id, r.checkedFiles, stampedAt));
        if (r.timestamp.qualified !== undefined) io.out(m.stampQualified(r.timestamp.qualified, listDetail(r.timestamp.list)));
      } else {
        io.err(m.folderBad(r.id));
        if (r.problem !== undefined) io.err(m.folderDetail('manifest', r.problem));
        for (const name of r.missing) io.err(m.folderDetail('missing', name));
        for (const name of r.changed) io.err(m.folderDetail('changed', name));
        if (r.timestamp.status === 'invalid') io.err(m.folderDetail('stamp', r.timestamp.problem ?? ''));
        if (r.custody?.status === 'invalid') io.err(m.folderDetail('custody', r.custody.problem ?? ''));
        for (const p of r.pdfa) if (p.result === 'fail') io.err(m.folderDetail('pdfa', `${p.path} (${p.target})`));
      }
      for (const p of r.pdfa) {
        if (p.result === 'error') io.err(m.folderDetail('pdfa-error', `${p.path} (${p.target})`));
      }
      for (const name of r.unlisted) io.err(m.folderDetail('unlisted', name));
      if (r.custody?.status === 'valid') {
        const lastAt = r.custody.lastStampedAt === undefined ? undefined : formatIsoWithOffset(r.custody.lastStampedAt, localOffsetMinutes(r.custody.lastStampedAt));
        io.out(m.custodyInfo(r.custody.events, r.custody.stamped, lastAt));
        if ((r.custody.openHandovers ?? []).length > 0) io.out(m.custodyOpen(r.custody.openHandovers ?? []));
        if ((r.custody.unlinkedReceipts ?? []).length > 0) io.out(m.custodyUnlinked(r.custody.unlinkedReceipts ?? []));
      }
      if ((r.custody?.extraInvalid ?? 0) > 0) io.err(m.custodyExtraInvalid(r.custody?.extraInvalid ?? 0));
      if ((r.custody?.late ?? 0) + (r.custody?.lateInvalid ?? 0) > 0) ((r.custody?.lateInvalid ?? 0) > 0 ? io.err : io.out)(m.custodyLate(r.custody?.late ?? 0, r.custody?.lateInvalid ?? 0));
      // A device signature on its own proves only that the key the record
      // next to it names made it; who that device is, only a case's device
      // register says.
      const signers = new Map((r.custody?.signedLines ?? []).map((l) => [l.deviceId, l.fingerprint]));
      for (const [id, fp] of signers) io.out(m.custodyDeviceSigned((r.custody?.signedLines ?? []).filter((l) => l.deviceId === id).length, id, fp));
      if (r.privateRecord !== undefined) (r.privateRecord === 'differs' ? io.err : io.out)(m.privateInfo(r.privateRecord));
      if (r.timestampReport?.status === 'inconsistent') io.err(m.stampSummaryInconsistent(r.timestampReport.problem ?? ''));
      for (const t of r.extraTimestamps ?? []) (t.status === 'valid' ? io.out : io.err)(m.extraStampLine(t.file, t.status, t.genTime === undefined ? (t.problem ?? '') : formatIsoWithOffset(t.genTime, localOffsetMinutes(t.genTime))));
      for (const w of r.waczSignatures ?? []) (w.status === 'valid' ? io.out : io.err)(m.waczSignatureLine(w.file, w.status, w.detail));
      emit('validated', {
        id: r.id,
        folder: r.folder,
        ok: r.ok,
        checkedFiles: r.checkedFiles,
        missing: r.missing,
        changed: r.changed,
        unlisted: r.unlisted,
        timestamp: {
          status: r.timestamp.status,
          ...(stampedAt === undefined ? {} : { genTime: stampedAt }),
          ...(r.timestamp.problem === undefined ? {} : { problem: r.timestamp.problem }),
          ...(r.timestamp.qualified === undefined ? {} : { qualified: r.timestamp.qualified }),
          ...(r.timestamp.list === undefined ? {} : { trustedList: r.timestamp.list.outcome }),
        },
        pdfa: r.pdfa,
        ...(r.custody === undefined ? {} : { custody: r.custody }),
        ...(r.privateRecord === undefined ? {} : { privateRecord: r.privateRecord }),
        ...(r.timestampReport === undefined ? {} : { timestampReport: r.timestampReport }),
        ...(r.problem === undefined ? {} : { problem: r.problem }),
      });
    }
    io.out(m.validateSummary(good, folders.length - good));
    emit('summary', { checked: folders.length, ok: good, failed: folders.length - good });
    return good === folders.length ? EXIT.ok : EXIT.someFailed;
  }
  if (options.input === undefined) {
    io.err(m.noInput);
    emit('error', { code: 'usage', message: m.noInput });
    return EXIT.usage;
  }

  let text: string;
  try {
    text = await readInput(options.input);
  } catch (error) {
    io.err(m.cannotRead(options.input, reason(error, '')));
    emit('error', { code: 'usage', message: m.cannotRead(options.input, reason(error, '')) });
    return EXIT.usage;
  }
  const list = parseLinkList(text);
  for (const s of list.skipped) io.err(m.skippedLine(s.line, s.text));
  if (list.urls.length === 0) {
    io.err(m.noUrls);
    emit('error', { code: 'usage', message: m.noUrls });
    return EXIT.usage;
  }

  let folder = options.outDir;
  // With --case the output folder must already be a case with an intact log
  // or, for an encrypted case, an intact seal. Captures for an encrypted
  // case are made in a private working folder inside it, locked into the
  // case right away and removed; no key that opens the case is needed.
  let encryptedCase = false;
  // A case stored in OCFL: captures are saved in a private working folder
  // and then taken into the case as objects (see importCapture).
  let ocflCase = false;
  let caseIdOfCase = '';
  let casePin: Pin | undefined;
  let caseExpected: string | undefined;
  let caseGiven: string | undefined;
  let caseLocations: string[] = [];
  let caseReplacing = false;
  let caseSigned: string | undefined;
  let caseLines: readonly string[] = [];
  if (options.caseDir !== undefined) {
    try {
      // Before a page is loaded or anything is written.
      await refuseNotReal(options.caseDir);
      if (await isEncryptedCase(options.caseDir)) {
        await refuseIncomplete(options.caseDir);
        // The case must carry the fingerprint this device pinned (or the
        // user gave) and continue the state seen last; see casesign.ts.
        // The device knows cases by identifier and by folder: a folder that
        // held another case, another fingerprint than the one pinned, or a
        // seal that does not continue the state seen last are refused.
        caseIdOfCase = await readPlainText(join(options.caseDir, 'case.json')).then((t) => (JSON.parse(t) as { caseId?: string }).caseId ?? '', () => '');
        caseLocations = [...new Set([resolve(options.caseDir), await realpath(options.caseDir).catch(() => resolve(options.caseDir as string))])];
        const known = await readPin(caseIdOfCase, caseLocations, env).catch(() => {
          throw new CryptError('pin-store', pinFile(env));
        });
        caseGiven = options.caseFingerprint === undefined ? undefined : normaliseFingerprint(options.caseFingerprint);
        // An unknown case in a folder where other cases were seen (another
        // stick on the same mount point, or a swap) needs the fingerprint.
        if (known.otherCasesThere && caseGiven === undefined) throw new CryptError('broken', m.caseReplacedAt);
        if (options.replacePin && caseGiven === undefined) throw new CryptError('broken', m.replacePinNeedsFingerprint);
        // --replace-pin takes on a new fingerprint; with the same one it
        // changes nothing, so a roll-back is still found.
        casePin = known.pin;
        if (options.replacePin && casePin !== undefined && casePin.fingerprint !== caseGiven) {
          casePin = undefined;
          caseReplacing = true;
        }
        if (caseGiven !== undefined && casePin !== undefined && caseGiven !== casePin.fingerprint) throw new CryptError('broken', m.fingerprintConflict);
        caseExpected = caseGiven ?? casePin?.fingerprint;
        const caseFolder = options.caseDir;
        const { seen: seal, step, preliminary } = await lookTwice(caseFolder, () => checkSeal(caseFolder, options.trustedList ? indexLists : undefined, caseExpected), (x) => x.ok || x.destroyed !== undefined);
        // An entry that is null comes from a spoilt file; it continues nothing.
        tellStep(io, m, step, stateOf(seal, casePin !== undefined && !(casePin !== null && continuesPin(casePin, await sealLinesOf(caseFolder)))));
        if (preliminary) io.err(m.checkPreliminary);
        if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
        if (seal.signature?.problem !== undefined) throw new CryptError('signature', seal.signature.problem);
        if (!seal.ok) throw new CryptError('broken', seal.problem ?? 'seal');
        // The first format takes no captures; said before any page is loaded.
        if (await inOldFormat(options.caseDir)) throw new CryptError('old-format', options.caseDir);
        const sealLines = (await readFile(join(options.caseDir, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '');
        if (casePin !== undefined && !continuesPin(casePin, sealLines)) throw new CryptError('signature', 'rolled-back');
        caseSigned = seal.signature?.state === 'valid' ? (seal.signature.fingerprint ?? '') : undefined;
        caseLines = sealLines;
        encryptedCase = true;
        // The working folder is made later in the system's private
        // temporary folder (on the system disk), never inside the case:
        // the case may sit on a stick or in a synced folder.
        folder = options.caseDir;
      } else if (await hasEncryptedFiles(options.caseDir)) throw new CryptError('broken', m.caseMismatch);
      else {
        // A plain case with a signing key is checked like an encrypted one
        // (signatures, fingerprint, pin); a device it revoked is refused.
        const guard = await guardAnyCase(options.caseDir, { ...(options.caseFingerprint === undefined ? {} : { expectedFingerprint: options.caseFingerprint }), replacePin: options.replacePin, highRisk: options.profile === 'high-risk', env });
        if (guard.unregistered === true) io.err(m.deviceNotRegistered);
        ocflCase = true;
        // A case keeps each capture as its own stored folder; a ZIP would
        // only be unpacked again.
        if (options.bundle === 'zip') io.err(m.caseZipIgnored);
        // In an unencrypted case the private record lies inside the case and
        // travels with it when the case is passed on; say so before saving.
        if (options.privateRecord) io.err(m.casePrivateRecordInPlainCase);
      }
    } catch (error) {
      const text = caseText(m, error) ?? (error instanceof CryptError ? m.cryptProblem(error.reason, error.message) : m.cannotRead(options.caseDir, reason(error, '')));
      io.err(text);
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    }
  }
  // The level is named first; missing protections are a warning on the
  // error stream, so they cannot be overlooked in a log.
  const level = levelProfile(options.profile);
  // Saving into an encrypted case already gives the encrypted case, the
  // capture into it and the encrypted private record; a hardware token
  // counts when the case has a hardware recipient.
  let hardware = false;
  if (encryptedCase) {
    // Only the recipient files case.json names count.
    const named = await readPlainText(join(options.caseDir as string, 'case.json')).then((t) => (JSON.parse(t) as { encrypted?: { recipients?: Array<{ id?: string }> } }).encrypted?.recipients ?? [], () => []);
    for (const r of named) if (typeof r.id === 'string' && /^[0-9a-f]{64}$/u.test(r.id) && (await readFile(join(options.caseDir as string, 'recipients', `${r.id}.pub`), 'utf8').catch(() => '')).includes('age1tagpq1')) hardware = true;
  }
  const missing = level.planned.filter((p) => !(encryptedCase && (p === 'encrypted-case' || p === 'capture-into-case' || p === 'encrypted-private-record')) && !(hardware && p === 'hardware-token'));
  (missing.length === 0 ? io.out : io.err)(m.profileInfo(level.level, missing));
  // At the highest level a direct path is shown as a risk, not refused: the
  // user decides (some work needs their own address, for example a log-in).
  if (level.level === 'high-risk' && options.proxy === undefined) io.err(m.directPathRisk);
  if (encryptedCase) {
    // Unsigned cases (made before signatures existed) are refused at the
    // highest level; a signed case seen for the first time is pinned, but
    // at the highest level only with a fingerprint given by the user.
    const refuse = (text: string): number => {
      io.err(text);
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    };
    if (caseSigned === undefined) {
      if (level.level === 'high-risk') return refuse(m.caseUnsignedRefused);
      io.err(m.caseUnsigned);
    } else if (casePin === undefined || !casePin.verified) {
      // A pin counts as verified only once the user typed the fingerprint.
      if (caseGiven === undefined && level.level === 'high-risk') return refuse(m.caseNeedsFingerprint);
      if (casePin === undefined || caseGiven !== undefined) {
        casePin = pinAt(caseSigned, caseLines, caseGiven !== undefined);
        await writePin(caseIdOfCase, caseLocations, casePin, env, caseReplacing);
        io.err(caseGiven === undefined ? m.casePinnedFirst(caseSigned) : m.casePinned(caseSigned));
      }
    }
  }
  if (level.level === 'high-risk') {
    // High-risk: captures go only into an encrypted case, and the disk must
    // be encrypted by the system, as plain text cannot be wiped from SSDs.
    if (!encryptedCase) {
      io.err(m.highRiskNeedsCase);
      emit('error', { code: 'usage', message: m.highRiskNeedsCase });
      return EXIT.usage;
    }
    const disk = await diskEncryption();
    if (disk !== 'on') {
      const text = m.diskEncryption(disk);
      io.err(text);
      if (disk === 'off') {
        emit('error', { code: 'usage', message: text });
        return EXIT.usage;
      }
    }
  }
  // Proxy path: the proxy must answer before any request is made, the
  // browser is started or a folder is made. There is no fallback to a
  // direct path; a missing proxy stops the run.
  if (options.proxy !== undefined) {
    try {
      await checkProxy(options.proxy);
      io.out(m.proxyReady(proxyLabel(options.proxy)));
    } catch (error) {
      const text = m.proxyMissing(proxyLabel(options.proxy), reason(error, ''));
      io.err(text);
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    }
  }
  // Cloud and sync services copy every capture to outside servers: a note
  // at the standard level, a refusal above it unless the user overrides it.
  const synced = await findSyncService(folder, homedir(), env);
  if (synced !== undefined) {
    const refuse = level.defaults.refuseSyncedFolders && !options.allowSyncedFolder;
    const text = m.syncedFolder(synced.service, synced.where, refuse);
    io.err(text);
    if (refuse) {
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    }
  }
  if (level.defaults.spotlightAdvice && process.platform === 'darwin' && !spotlightSkips(folder)) io.err(m.spotlightAdvice);
  let forgetWork = (): void => undefined;
  try {
    if (encryptedCase || ocflCase) {
      // Plain working folders left by an earlier run that was cut short.
      // Plain working folders older than an hour are most likely left by a
      // run that was cut short (a run still going would be younger).
      const old: string[] = [];
      for (const n of (await readdir(tmpdir()).catch(() => [] as string[])).filter((x) => /^ptp-(work|rekey|case|verify|verapdf)-/u.test(x))) {
        const full = join(tmpdir(), n);
        const empty = (await readdir(full).catch(() => ['?'])).length === 0;
        const age = await stat(full).then((x) => Date.now() - x.mtimeMs, () => 0);
        if (age <= 60 * 60 * 1000) continue;
        // Empty folders (from a run that stopped before capturing) go quietly,
        // but only old ones: a young one may belong to another run that has
        // not written into it yet and could not save its pages without it.
        if (empty) await rm(full, { recursive: true, force: true });
        else old.push(full);
      }
      if (old.length > 0) io.err(m.plainLeftovers(old.join(', ')));
      folder = await mkdtemp(join(tmpdir(), 'ptp-work-'));
      forgetWork = removeOnSignal(folder);
    } else await mkdir(folder, { recursive: true });
  } catch (error) {
    io.err(m.cannotCreateFolder(folder, reason(error, '')));
    emit('error', { code: 'usage', message: m.cannotCreateFolder(folder, reason(error, '')) });
    return EXIT.usage;
  }

  let filters: FilterSet | undefined;
  let unavailable: string | undefined;
  if (options.adblock) {
    io.out(m.filtersLoading);
    try {
      filters = await loadFilterSet({ folder: cacheFolder(env) });
      io.out(filters.stale ? m.filtersStale(filters.fetchedAt) : m.filtersReady(filters.fetchedAt));
    } catch (error) {
      unavailable = reason(error, '');
      io.err(m.filtersUnavailable(unavailable));
    }
  } else {
    io.out(m.filtersOff);
  }

  let validator: Validator = { kind: 'none', label: '', check: () => Promise.resolve('error' as const) };
  if (options.pdfaCheck === 'off') {
    io.out(m.checkOff);
  } else {
    validator = await findValidator(options.pdfaCheck, pdfStays);
    io.out(validator.kind === 'none' ? m.checkMissing : m.checkReady(validator.label));
  }

  let clock: ClockInfo = { method: 'system', note: 'Time server not asked (--no-time-sync)' };
  let clockOffsetMs = 0;
  if (options.timeSource === undefined) {
    io.out(m.clockOff);
  } else if (options.proxy !== undefined && !options.directTimeSync) {
    // NTP runs over UDP, which a SOCKS proxy (and Tor) cannot carry. Asking
    // the time server directly would show the user's address at the moment
    // of the capture, so it is skipped; the time-stamp, which does go
    // through the proxy, confirms the time for others.
    clock = { method: 'system', note: 'Time server not asked: the network path is a proxy, and NTP (UDP) cannot pass it' };
    io.err(m.clockOffProxy);
  } else {
    if (options.proxy !== undefined) io.err(m.clockDirect);
    const synced = await syncClock(options.timeSource);
    clock = synced.clock;
    clockOffsetMs = synced.offsetMs;
    if (clock.method === 'system') io.err(m.clockSystem(synced.problems[0] ?? ''));
    else io.out(m.clockSynced(clock.method, `${TIME_SOURCES[options.timeSource]?.label ?? ''} ${clock.server ?? ''}`.trim(), clockOffsetMs));
  }
  const now = (): Date => new Date(Date.now() - clockOffsetMs);
  // Built-in keys, addresses and lists may be out of date in an old copy of
  // the tool; say so before saving, without stopping.
  const late = overdue(loadReferences());
  if (late.length > 0) io.err(m.referencesOverdue(late.map((r) => `${options.locale === 'de' ? (r.nameDe ?? r.name) : r.name} (${r.checkedAt})`)));
  // With --timestamp-all every authority in the list stamps; the user's own
  // authority stays first, so its stamp is the main one (manifest.tsr).
  const authorities = options.tsa === undefined ? DEFAULT_AUTHORITIES : options.timestampAll ? [options.tsa, ...DEFAULT_AUTHORITIES] : [options.tsa];
  // Trusted lists are only loaded for the user's own authority, and only
  // when a time-stamp needs them.
  const lists: TrustedLists | undefined = options.tsa !== undefined && options.timestamp && options.trustedList ? indexLists : undefined;
  if (options.tsa !== undefined && options.timestamp && !options.trustedList) io.out(m.trustedListOff);
  if (!options.timestamp) io.out(m.stampOff);
  // Log-in data is read once, before any page is saved: a missing keychain
  // entry or a wrong passphrase stops the run instead of producing captures
  // without the time-stamp the user asked for. Only the reference is shown.
  let credentials: Credentials | undefined;
  if (options.timestamp && options.tsa?.auth !== undefined) {
    try {
      credentials = await resolveCredentials(options.tsa.auth, env);
      io.out(m.secretRead(describeRef(options.tsa.auth.secret)));
    } catch (error) {
      const text = error instanceof SecretError ? m.secretProblem(error.reason, error.message) : m.secretProblem('failed', describeRef(options.tsa.auth.secret));
      io.err(text);
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    }
  }
  // The WACZ signing key is read once, before any page is saved; a key that
  // cannot be used stops the run, as the user asked for signed archives.
  let waczSign: { signer: ReturnType<typeof waczSigner>; publicKeySha256: string } | undefined;
  if (options.waczKey !== undefined && options.wacz) {
    try {
      const key = loadWaczKey((await readSecret(options.waczKey, env)).value);
      waczSign = { signer: waczSigner(key), publicKeySha256: publicKeyOf(key).sha256 };
      io.out(m.waczKeyRead(describeRef(options.waczKey)));
    } catch (error) {
      const text = error instanceof SecretError ? m.secretProblem(error.reason, error.message) : m.waczKeyProblem((error as Error).message);
      io.err(text);
      emit('error', { code: 'usage', message: text });
      return EXIT.usage;
    }
  }
  let extractor: string | undefined;
  if (options.article) {
    try {
      extractor = await loadExtractor();
    } catch (error) {
      io.err(m.articleUnavailable(reason(error, '')));
    }
  } else {
    io.out(m.articleOff);
  }

  let browser;
  try {
    browser = await launchChrome(options.chromePath, options.proxy);
  } catch (error) {
    // Chromium in a container often cannot start its sandbox; say so
    // plainly instead of showing the launcher's bare exit code. The sandbox
    // is never switched off by this tool.
    const sandbox = error instanceof Error && /No usable sandbox/u.test(error.message);
    const text = sandbox ? m.chromeSandbox : m.chromeMissing(reason(error, ''));
    io.err(text);
    emit('error', { code: 'usage', message: text });
    return EXIT.usage;
  }

  emit('start', {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    urls: list.urls.length,
    outDir: folder,
    clock,
    adBlocking: filters !== undefined ? 'filter-lists' : unavailable !== undefined ? 'unavailable' : 'off',
    pdfaCheck: options.pdfaCheck === 'off' ? 'off' : validator.kind === 'none' ? 'none' : validator.label,
    timestamp: options.timestamp,
    tlp: options.tlp,
  });
  const timeoutMs = options.timeoutSeconds * 1000;
  const timedOut = m.timedOut(options.timeoutSeconds);
  // The TDM check asks the page's server with the browser's own user-agent
  // text, so it does not stand out; each server is asked once per run.
  const userAgent = await browser.userAgent().catch(() => 'Mozilla/5.0');
  const tdmCache: TdmCache = new Map();
  // Facts for every capture log of this run: where and how it ran. No user
  // or computer names, no folder paths.
  const environment = {
    os: `${type()} ${release()}`,
    arch: arch(),
    runtime: `Node.js ${process.version}`,
    browser: await browser.version().catch(() => 'unknown'),
  };
  const settings: Record<string, string | number | boolean> = {
    timeoutSeconds: options.timeoutSeconds,
    adBlocking: filters !== undefined,
    article: options.article,
    mhtml: options.mhtml,
    screenshot: options.screenshot,
    wacz: options.wacz,
    networkEvidence: options.networkEvidence,
    tdmCheck: options.tdmCheck,
    // Only the kind of path, never the proxy's address (that one is kept in
    // the private record): the record is passed on, and the reader needs to
    // know that the server saw another location.
    networkPath: options.proxy === undefined ? 'direct' : PROXY_VIA,
    ...(options.proxy === undefined ? {} : { timeSyncDirect: options.directTimeSync }),
    pdfaCheck: options.pdfaCheck === 'off' ? 'off' : validator.kind === 'none' ? 'none' : validator.label,
    clock: clock.method === 'system' ? 'system' : `${clock.method} ${clock.server ?? ''}`.trim(),
    timestamp: options.timestamp,
    timestampAuthorities: options.timestamp ? authorities.map((a) => a.name).join(', ') : 'off',
    timestampAll: options.timestamp && options.timestampAll,
    protectionLevel: options.profile,
    waczSigned: waczSign !== undefined,
    trustedList: options.tsa !== undefined && options.timestamp && options.trustedList,
    tlp: options.tlp,
    locale: options.locale,
  };
  const filterLists =
    filters === undefined
      ? undefined
      : { lists: filters.lists, fetchedAt: filters.fetchedAt, sha256: createHash('sha256').update(filters.engine.serialize()).digest('hex') };
  const references = loadReferences().map((r) => ({ id: r.id, ...(r.asOf === undefined ? {} : { asOf: r.asOf }), checkedAt: r.checkedAt }));
  const failures: Array<{ url: string; reason: string }> = [];
  let saved = 0;
  let appendFailed = false;
  // Files of the capture's side folder not taken into the case (see
  // importCapture), for the JSON output.
  let setAsideFiles: readonly string[] | undefined;
  try {
    for (const [index, url] of list.urls.entries()) {
      setAsideFiles = undefined;
      io.out(m.saving(index + 1, list.urls.length, url));
      try {
        const log = new StepLog(now);
        // One fixed identifier per capture, shared by record, manifest, log,
        // index and chain of custody.
        const captureId = randomUUID();
        let captureLog: CaptureLog | undefined;
        const result = await withTimeout(
          capturePageAt(browser, url, {
            log,
            locale: options.locale,
            tlp: options.tlp,
            timeoutMs,
            httpError: m.httpError,
            now,
            ...(extractor === undefined ? {} : { extractor }),
            mhtml: options.mhtml,
            screenshot: options.screenshot,
            wacz: options.wacz,
            network: options.networkEvidence,
            viaProxy: options.proxy !== undefined,
            ...(filters === undefined ? {} : { filters: filters.engine }),
          }),
          timeoutMs * 2,
          timedOut,
        );
        const adBlocking: AdBlocking =
          filters !== undefined
            ? {
                mode: 'filter-lists',
                lists: filters.lists,
                listsFetchedAt: filters.fetchedAt,
                blockedRequests: result.blockedRequests,
                hiddenElements: result.hiddenElements,
              }
            : unavailable !== undefined
              ? { mode: 'unavailable', reason: unavailable }
              : { mode: 'off' };
        const capture = result.capture;
        // Personal and internal data is removed here, before anything is
        // written (see the network part of the record in core).
        const network = result.network === undefined ? undefined : buildNetworkEvidence(result.network);
        // Reservations of text and data mining: header and meta come with
        // the page; the two well-known files are fetched once per server.
        const tdm = await log.run(
          'check-tdm',
          () =>
            checkTdm({
              finalUrl: capture.finalUrl,
              ...(result.mainHeaders === undefined ? {} : { headers: result.mainHeaders }),
              ...(capture.tdmMeta === undefined ? {} : { meta: capture.tdmMeta }),
              metaRead: capture.page !== undefined,
              fetchFiles: options.tdmCheck,
              userAgent,
              checkedAt: ((at) => formatIsoWithOffset(at, localOffsetMinutes(at)))(now()),
              cache: tdmCache,
            }),
          (t) => `${t.status}${t.findings.length === 0 ? '' : ` (${[...new Set(t.findings.map((f) => f.source))].join(', ')})`}`,
        );
        const main = await log.run('check-pdfa', () => settlePdfA2(capture, validator), (r) => `${r.status.target}: ${r.status.result ?? 'not checked'}`);
        const article = articleFileFor(capture, { topics: options.topics, tags: options.tags, tdm });
        const extras: Array<{ role: 'mhtml' | 'screenshot' | 'wacz'; data: Uint8Array }> = [];
        if (capture.mhtml !== undefined) extras.push({ role: 'mhtml', data: capture.mhtml });
        if (capture.screenshot !== undefined) extras.push({ role: 'screenshot', data: capture.screenshot });
        const exchanges = result.exchanges;
        if (exchanges !== undefined) {
          if (exchanges.length > 0) {
            extras.push({
              role: 'wacz',
              // The browser stamps answers with its own wall clock; apply the
              // same correction as for the retrieval time.
              data: await log.run('build-web-archive', () => buildWacz(exchanges.map((x) => ({ ...x, date: new Date(x.date.getTime() - clockOffsetMs) })), { url: capture.finalUrl, title: capture.title, date: capture.retrievedAt, software: `${TOOL_NAME} ${TOOL_VERSION}` }, waczSign?.signer), (b) => `${b.byteLength} bytes${waczSign === undefined ? '' : ', signed'}`),
            });
          }
        }
        let copyStatus: string = '';
        let stampProblem: string | undefined;
        let stampAuthority = '';
        let stampLevel: QualifiedLevel | undefined;
        let stampList: ListCheck | undefined;
        let extraStamps: string[] = [];
        let extraFailed: string[] = [];
        const bundle = await saveBundle(folder, capture, {
          pdf: main.bytes,
          pdfa: main.status,
          tlp: options.tlp,
          ...(article === undefined ? {} : { article }),
          extras,
          makeRecord: (id, files) => {
            log.note('write-record', `${files.length} files listed`);
            return evidenceForCapture(capture, {
              id,
              files,
              source: 'cli',
              captureId,
              captureEffects: captureEffectsFor({
                source: 'cli',
                adBlocking,
                ...(capture.finalUrlRedacted === true ? { finalUrlRedacted: true } : {}),
                ...(network === undefined ? {} : { networkRedactions: network.redactions }),
                scrolled: true,
              }),
              ...(options.collector === undefined && options.persona === undefined
                ? {}
                : { collector: { ...(options.collector === undefined ? {} : { pseudonym: options.collector }), ...(options.persona === undefined ? {} : { persona: options.persona }) } }),
              adBlocking,
              clock,
              ...(result.exchanges === undefined
                ? {}
                : {
                    webArchive: {
                      answers: result.exchanges.length,
                      skippedAnswers: result.skippedAnswers ?? 0,
                      credentialsRemoved: false,
                      redactedAddresses: 0,
                      ...(waczSign === undefined || result.exchanges.length === 0 ? {} : { signedWith: { publicKeySha256: waczSign.publicKeySha256, standard: WACZ_SIGNING_STANDARD } }),
                    },
                  }),
              ...(options.rating === undefined ? {} : { rating: options.rating }),
              ...(network === undefined ? {} : { network }),
              tdm,
              ...(options.topics.length === 0 ? {} : { topics: options.topics }),
              ...(options.tags.length === 0 ? {} : { tags: options.tags }),
            });
          },
          makeLog: (id, cid) => {
            captureLog = buildCaptureLog({ id, captureId: cid, source: 'cli', environment, settings, ...(filterLists === undefined ? {} : { filterLists }), references, steps: log.steps });
            return new TextEncoder().encode(`${JSON.stringify(captureLog, null, 2)}\n`);
          },
          locale: options.locale,
          makeReport: (record, files, sealed) => new TextEncoder().encode(captureReport(record, captureLog, files, options.locale, sealed)),
          ...(options.privateRecord || (encryptedCase && level.level !== 'standard')
            ? {
                makePrivateRecord: (id: string, cid: string) =>
                  buildPrivateRecord(id, cid, {
                    outDir: folder,
                    ...(options.proxy === undefined ? {} : { proxy: proxyLabel(options.proxy) }),
                    ...(options.collectorName === undefined ? {} : { collectorName: options.collectorName }),
                    ...(options.collectorIp === undefined ? {} : { collectorIp: options.collectorIp }),
                  }, now()),
              }
            : {}),
          custody: {
            now,
            ...(options.collector === undefined ? {} : { actor: options.collector }),
            ...(options.performerRole === undefined ? {} : { performerRole: options.performerRole }),
            ...(options.timestamp ? { stamp: lineStamper(authorities, credentials, lists, options.timestampAll) } : {}),
          },
          makePdfA3: async (json) => {
            const copy = await log.run('build-pdfa3-copy', () => buildPdfA3(capture, main.level, json, validator, article), (c) => `${c.status.target}: ${c.status.result ?? 'not checked'}`);
            copyStatus = copy.status.result === 'pass' ? copy.status.target : '–';
            return { bytes: copy.bytes, pdfa: copy.status };
          },
          ...(options.timestamp
            ? {
                stampManifest: async (manifest: Uint8Array) => {
                  const stampOptions = {
                    ...(credentials === undefined ? {} : { credentials }),
                    ...(lists === undefined ? {} : { anchors: (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain) }),
                  };
                  // Normally the first authority that answers stamps. With
                  // --timestamp-all every authority is asked at the same
                  // time; the first success in list order is the main stamp,
                  // the others are kept as extra stamps over the same bytes.
                  const all = options.timestampAll ? await Promise.all(authorities.map((a) => stampBytes(manifest, [a], stampOptions))) : [await stampBytes(manifest, authorities, stampOptions)];
                  const stamped = all.find((s) => s.result !== undefined) ?? { result: undefined, errors: all.flatMap((s) => s.errors) };
                  if (stamped.result === undefined) {
                    stampProblem = stamped.errors.join('; ');
                    return undefined;
                  }
                  const got = stamped.result;
                  const extra = all.filter((s) => s !== stamped && s.result !== undefined).map((s) => ({ response: s.result!.response, genTime: s.result!.genTime, authority: s.result!.authority.name }));
                  extraStamps = extra.map((e) => e.authority);
                  extraFailed = options.timestampAll ? all.filter((s) => s.result === undefined).flatMap((s) => s.errors.map((e) => e.split(':')[0] ?? e)) : [];
                  stampAuthority = got.authority.name;
                  // Only the user's own authority gets a qualification check;
                  // the built-in free ones are not qualified.
                  if (got.authority.builtIn === true) return { response: got.response, genTime: got.genTime, authority: got.authority.name, extra };
                  stampList = lists === undefined ? undefined : await lists.check(got.chain, got.genTime);
                  stampLevel = qualifiedLevel(stampList, got.qualifiedStatement, got.authority.qualified);
                  const record = qualificationRecord({ ...got, authority: got.authority.name }, stampList, got.authority.qualified, now());
                  return {
                    response: got.response,
                    genTime: got.genTime,
                    authority: got.authority.name,
                    check: new TextEncoder().encode(`${JSON.stringify(record, null, 2)}\n`),
                    qualified: stampLevel,
                    extra,
                  };
                },
              }
            : {}),
        });
        saved += 1;
        // Inside an encrypted case each capture is packed and encrypted
        // anyway; a plain ZIP first would only remove the folder it needs.
        const zipPath = options.bundle === 'zip' && !encryptedCase && !ocflCase ? await packBundle(bundle) : undefined;
        io.out(zipPath === undefined ? m.saved(`${bundle.id}/${bundle.pdfName}`) : m.saved(`${bundle.id}.zip`));
        if (options.caseDir !== undefined && encryptedCase) {
          // Locked into the encrypted case and removed from the working
          // folder at once; a failure is reported and the capture is kept.
          try {
            const r = await appendToEncryptedCase(options.caseDir, bundle.folder, { ...(options.collector === undefined ? {} : { actor: options.collector }), ...(options.performerRole === undefined ? {} : { performerRole: options.performerRole }), now: now(), ...(options.timestamp ? { stamp: lineStamper(authorities, credentials, lists, options.timestampAll) } : {}), ...(options.trustedList ? { lists: indexLists } : {}), ...(caseSigned === undefined ? {} : { fingerprint: caseSigned }), ...(casePin === undefined ? {} : { pin: casePin }) });
            if (r.pin !== undefined && r.pin.fingerprint === caseSigned) {
              casePin = r.pin;
              // The capture is in the case already; a pin that cannot be
              // stored is only a warning.
              await writePin(caseIdOfCase, caseLocations, r.pin, env).catch((error: unknown) => io.err(m.pinNotStored(pinFile(env), reason(error, ''))));
            }
            await rm(bundle.folder, { recursive: true, force: true });
            for (const n of await readdir(folder)) if (n.startsWith(`${bundle.id}_`)) await rm(join(folder, n), { recursive: true, force: true });
            io.out(`      ${m.caseDone(r.event.action, r.event.seq, r.event.members, r.event.root)}`);
            if (r.stampedAt !== undefined) io.out(m.caseStamped(r.event.seq, formatIsoWithOffset(r.stampedAt, localOffsetMinutes(r.stampedAt))));
            if (r.stampFailed === true) io.err(m.caseStampFailed(r.event.seq));
          } catch (error) {
            appendFailed = true;
            io.err(error instanceof CryptError ? m.cryptProblem(error.reason, error.message) : (caseText(m, error) ?? shown(reason(error, ''))));
          }
        } else if (options.caseDir !== undefined) {
          // Taken into the case right after saving; a failure here is
          // reported, the capture itself stays.
          try {
            const r = await importCapture(options.caseDir, bundle.folder, { copied: false, withPrivateRecord: options.privateRecord, ...(options.collector === undefined ? {} : { actor: options.collector }), ...(options.performerRole === undefined ? {} : { performerRole: options.performerRole }), now: now(), ...(options.timestamp ? { stamp: lineStamper(authorities, credentials, lists, options.timestampAll) } : {}), ...(options.trustedList ? { lists: indexLists } : {}) });
            // Taken in: the working copy goes (the case holds it now), but
            // files set aside stay with it, so nothing is lost unseen.
            await rm(bundle.folder, { recursive: true, force: true });
            setAsideFiles = r.setAside;
            if (r.setAside !== undefined) io.err(m.chainLeftoversSetAside(r.setAside));
            else for (const n of await readdir(folder)) if (n.startsWith(`${bundle.id}_`)) await rm(join(folder, n), { recursive: true, force: true });
            io.out(`      ${m.caseDone(r.event.action, r.event.seq, r.event.members, r.event.root)}`);
            if (r.stampedAt !== undefined) io.out(m.caseStamped(r.event.seq, formatIsoWithOffset(r.stampedAt, localOffsetMinutes(r.stampedAt))));
            if (r.stampFailed === true) io.err(m.caseStampFailed(r.event.seq));
          } catch (error) {
            appendFailed = true;
            io.err(caseText(m, error) ?? shown(reason(error, '')));
          }
        }
        emit('saved', {
          url,
          ...(setAsideFiles === undefined ? {} : { setAside: setAsideFiles }),
          finalUrl: capture.finalUrl,
          title: capture.title,
          id: bundle.id,
          ...(zipPath === undefined ? { folder: ocflCase ? join(options.caseDir as string, bundle.id) : bundle.folder } : { zip: zipPath }),
          retrievedAt: bundle.record.retrieval.retrievedAt,
          files: bundle.files.map((f) => ({ path: f.path, role: f.role, sha256: f.sha256, sizeBytes: f.sizeBytes, ...(f.pdfa === undefined ? {} : { pdfa: f.pdfa }) })),
          ...(bundle.timestampedAt === undefined ? {} : { timestampedAt: formatIsoWithOffset(bundle.timestampedAt, localOffsetMinutes(bundle.timestampedAt)) }),
          ...(stampProblem === undefined ? {} : { timestampProblem: stampProblem }),
          ...(bundle.timestampQualified === undefined ? {} : { timestampQualified: bundle.timestampQualified }),
          identifiers: countIds(capture),
          notes: capture.notes.map((n) => n.kind),
          ...(filters === undefined ? {} : { blockedRequests: result.blockedRequests }),
        });
        if (main.aborted === true) io.err(m.checkAborted);
        else if (main.status.validated) {
          io.out(main.status.result === 'pass' ? m.checkResult(main.status.target, copyStatus) : m.checkFailed);
        }
        if (extras.length > 0) io.out(m.extrasSaved(extras.map((e) => e.role), extras.reduce((sum, e) => sum + e.data.length, 0)));
        for (const note of capture.notes) io.err(m.captureNote(note));
        if (result.exchanges !== undefined && result.exchanges.length === 0) io.err(m.waczEmpty);
        if ((result.skippedAnswers ?? 0) > 0) io.err(m.waczSkipped(result.skippedAnswers ?? 0));
        if (extractor !== undefined) io.out(article === undefined ? m.articleMissing(capture.page?.note ?? '') : m.articleSaved(countIds(capture)));
        // Cross-check: the authority's time must lie close to the stated
        // retrieval time; a large gap points to a wrong clock somewhere.
        if (bundle.timestampedAt !== undefined && Math.abs(bundle.timestampedAt.getTime() - capture.retrievedAt.getTime()) > MAX_STAMP_GAP_MS) {
          io.err(m.stampGap(Math.round(Math.abs(bundle.timestampedAt.getTime() - capture.retrievedAt.getTime()) / 60_000)));
        }
        if (bundle.timestampedAt !== undefined) {
          io.out(m.stampOk(stampAuthority, formatIsoWithOffset(bundle.timestampedAt, localOffsetMinutes(bundle.timestampedAt))));
          if (stampLevel !== undefined) io.out(m.stampQualified(stampLevel, listDetail(stampList)));
          if (bundle.custodyStampFailed === true) io.err(m.custodyStampFailed(1));
          if (options.timestampAll) io.out(m.stampsExtra(extraStamps, extraFailed));
        } else if (stampProblem !== undefined) {
          io.err(m.stampFailed(stampProblem));
        }
        if (network !== undefined) io.out(m.networkSaved(network));
        if (waczSign !== undefined && extras.some((e) => e.role === 'wacz')) io.out(m.waczSigned(waczSign.publicKeySha256));
        io.out(m.tdmInfo(tdm));
        if (filters !== undefined) io.out(m.blockedCount(result.blockedRequests));
      } catch (error) {
        const why = error instanceof Error && error.name === 'PageChangedError' ? m.pageChanged : reason(error, timedOut);
        failures.push({ url, reason: why });
        io.out(m.failed(why));
        emit('failed', { url, reason: why });
      }
    }
  } finally {
    await browser.close().catch(() => undefined);
    // The working folder of a case is removed if it is empty of captures;
    // a capture that could not be taken in stays and is reported.
    if (encryptedCase || ocflCase) {
      const left = (await readdir(folder).catch(() => [] as string[])).filter((n) => n !== 'index.jsonl');
      if (!appendFailed && left.length === 0) await rm(folder, { recursive: true, force: true });
      else io.err(m.workLeft(folder));
      forgetWork();
    }
  }

  io.out('');
  io.out(m.summary(saved, failures.length, encryptedCase || ocflCase ? (options.caseDir as string) : folder));
  // For an encrypted case the working folder is gone; name the case.
  emit('summary', { saved, failed: failures.length, outDir: encryptedCase || ocflCase ? (options.caseDir as string) : folder });
  if (failures.length > 0) {
    io.out(m.failedHeading);
    for (const f of failures) io.out(`  - ${f.url}\n    ${f.reason}`);
    return EXIT.someFailed;
  }
  return EXIT.ok;
}
