/**
 * What: All texts the command-line tool prints, in German and US English.
 * Why: The tool is used in both languages; one table keeps them complete.
 * Security/quality: Values from outside (addresses, error texts) are passed in
 *   as arguments and printed as plain text; nothing is interpreted.
 */
import type { CaptureNote, CaseProofProblem, Locale, NetworkEvidence, PlannedProtection, ProtectionLevel, TdmEvidence } from '@print-to-pdf/core';
import { LOG_MISSING, LOG_MISSING_KEY, type BegunPart, type FinishedStep } from './case.ts';
import type { StepWait } from './casejournal.ts';
import type { LeftOver } from './caseplace.ts';
import { KEY_WITHOUT_EVENT, SIGNATURE_WRONG, type SigningKeyFileState } from './plainsign.ts';
import type { MaybeSavedEntry } from './caseformat.ts';
import { looseShareFiles, type ShareGroup, type ShareSearch } from './sharesearch.ts';

/** Texts of the command-line tool. */
/**
 * What: Says in one language why a step with a journal cannot be finished
 *   now; takes the reason itself or its text form "why: detail" (as in the
 *   message of an error).
 * Why: The user must know whether to free space, wait or look closer.
 * Security/quality: File names and system codes only. A reason that is not
 *   known is shown as it is, never hidden.
 */
const stepWhy =
  (texts: Readonly<Record<StepWait['why'], (detail: string) => string>>, full: string, rights: string) =>
  (wait: StepWait | string): string => {
    const [why, detail] = typeof wait !== 'string' ? [wait.why, wait.detail] : wait.includes(': ') ? [wait.slice(0, wait.indexOf(': ')), wait.slice(wait.indexOf(': ') + 2)] : [wait, ''];
    if (why === 'failed' && (detail === 'ENOSPC' || detail === 'EDQUOT')) return `${full} (${detail})`;
    if (why === 'failed' && (detail === 'EACCES' || detail === 'EPERM' || detail === 'EROFS')) return `${rights} (${detail})`;
    return Object.hasOwn(texts, why) ? texts[why as StepWait['why']](detail) : String(wait);
  };
const stepWhyDe = stepWhy(
  {
    'changed-meanwhile': () => 'Die Akte wurde inzwischen verändert',
    files: (d) => `Datei fehlt oder ist nicht die richtige: ${d}`,
    signature: (d) => `keine gültige Signatur für diesen Schritt: ${d}`,
    seal: (d) => `das Siegel fehlt oder passt nicht zu diesem Schritt: ${d}`,
    'not-json': (d) => `kein lesbares JSON: ${d}`,
    'not-a-file': (d) => `keine Datei: ${d}`,
    locked: () => 'ein anderer Lauf arbeitet gerade an der Akte',
    failed: (d) => (d === '' ? 'unerwarteter Fehler' : `Fehler des Systems: ${d}`),
  },
  'kein freier Platz',
  'keine Rechte für diese Datei oder diesen Ordner',
);
const stepWhyEn = stepWhy(
  {
    'changed-meanwhile': () => 'The case was changed in the meantime',
    files: (d) => `a file is missing or not the right one: ${d}`,
    signature: (d) => `no valid signature for this step: ${d}`,
    seal: (d) => `the seal is missing or does not fit this step: ${d}`,
    'not-json': (d) => `not readable JSON: ${d}`,
    'not-a-file': (d) => `not a file: ${d}`,
    locked: () => 'another run is working on the case',
    failed: (d) => (d === '' ? 'unexpected error' : `system error: ${d}`),
  },
  'no free space',
  'no permission for this file or folder',
);

/**
 * What: What the notice on a waiting step needs to know of the case:
 *   "whole", it passes its check; "keyGone", its only problem is a trace of
 *   a signing key that case.json does not name; "damaged", anything else.
 * Why: The advice differs. After adding a key was cut short, a later seal
 *   line leaves exactly that trace, and only repeating the step helps.
 * Security/quality: "keyGone" is for a case that is not destroyed and has
 *   no other finding, so the advice never plays down a real change.
 */
export type CaseState = 'whole' | 'keyGone' | 'damaged';

/**
 * What: German and US English texts for each signature problem of an
 *   encrypted case (codes from casesign.ts).
 * Why: The same reason appears in checks, refusals and warnings.
 * Security/quality: Plain language; each text says what may have
 *   happened, so nobody signs or captures into a tampered case by mistake.
 */
const SIGNATURE_DE: Readonly<Record<string, string>> = {
  'no-signing': 'Die Akte ist nicht signiert, obwohl ein Fingerabdruck erwartet wird. Jemand könnte den Signaturschlüssel entfernt haben.',
  'signatures-missing': 'Die Akte hat einen Signaturschlüssel, aber keine Signatur. Signaturen wurden entfernt (oder ein Lauf wurde abgebrochen). Nicht signieren, bevor Sie mit einer vertrauenswürdigen Kopie verglichen haben.',
  'fingerprint-mismatch': 'Der Fingerabdruck der Akte passt nicht zum erwarteten. Das ist eine andere Akte oder ein ausgetauschter Schlüssel.',
  'bad-key': 'Der Signaturschlüssel in case.json ist ungültig.',
  'signature-invalid': 'Eine Signatur ist ungültig.',
  'rolled-back': 'Die Akte setzt den signierten oder zuletzt gesehenen Stand nicht fort: Sie wurde zurückgedreht oder ausgetauscht.',
  'case-json-changed': 'case.json wurde nach der letzten Signatur geändert.',
  'recipients-changed': 'Die Empfänger wurden nach der letzten Signatur geändert. Erfassungen könnten an fremde Schlüssel gehen.',
  'stamps-changed': 'Zeitstempel wurden nach der letzten Signatur entfernt oder ausgetauscht.',
  'signing-key-swapped': 'Der Signaturschlüssel in case.json ist nicht der, mit dem die Akte angelegt wurde. Jemand hat ihn ausgetauscht oder entfernt.',
  'signing-removed': 'case.json nennt keinen Signaturschlüssel, aber die Akte war signiert. Jemand hat den Schlüssel entfernt. Die Akte ist keine ältere, unsignierte Akte. Bitte mit einer vertrauenswürdigen Kopie vergleichen.',
  unconfirmed: 'Die Akte enthält Erfassungen ohne Schlüssel, die noch nicht bestätigt sind. Bitte zuerst „case sign“ ausführen und die Liste prüfen.',
  'unsigned-line': 'Nach der letzten Signatur steht eine Zeile, die kein Erfassen ohne Schlüssel ist (z. B. eine Löschung oder geänderte Dateiliste). Sie ist nicht signiert.',
};
const SIGNATURE_EN: Readonly<Record<string, string>> = {
  'no-signing': 'The case is not signed although a fingerprint is expected. Someone may have removed the signing key.',
  'signatures-missing': 'The case has a signing key but no signature. Signatures were removed (or a run was cut short). Do not sign it before you have compared it with a trusted copy.',
  'fingerprint-mismatch': 'The fingerprint of the case does not match the expected one. This is another case or a swapped key.',
  'bad-key': 'The signing key in case.json is not valid.',
  'signature-invalid': 'A signature is not valid.',
  'rolled-back': 'The case does not continue the signed or last seen state: it was rolled back or replaced.',
  'case-json-changed': 'case.json was changed after the last signature.',
  'recipients-changed': 'The recipients were changed after the last signature. Captures could go to someone else\'s keys.',
  'stamps-changed': 'Time-stamps were removed or swapped after the last signature.',
  'signing-key-swapped': 'The signing key in case.json is not the one the case was made with. Someone swapped or removed it.',
  'signing-removed': 'case.json names no signing key, but the case was signed. Someone removed the key. This is not an older, unsigned case. Please compare it with a trusted copy.',
  unconfirmed: 'The case holds captures without a key that are not confirmed yet. Please run "case sign" first and check the list.',
  'unsigned-line': 'After the last signature there is a line that is not a capture without a key (for example a destruction or a changed file list). It is not signed.',
};

export interface CliMessages {
  readonly usage: string;
  readonly noInput: string;
  readonly cannotRead: (file: string, reason: string) => string;
  readonly noUrls: string;
  readonly cannotCreateFolder: (folder: string, reason: string) => string;
  readonly skippedLine: (line: number, text: string) => string;
  readonly badTimeout: string;
  readonly chromeMissing: (reason: string) => string;
  readonly saving: (index: number, total: number, url: string) => string;
  readonly saved: (file: string) => string;
  readonly failed: (reason: string) => string;
  readonly summary: (ok: number, failed: number, folder: string) => string;
  readonly failedHeading: string;
  readonly timedOut: (seconds: number) => string;
  readonly httpError: (status: number) => string;
  readonly filtersLoading: string;
  readonly filtersReady: (fetchedAt: string) => string;
  readonly filtersStale: (fetchedAt: string) => string;
  readonly filtersUnavailable: (reason: string) => string;
  readonly filtersOff: string;
  readonly blockedCount: (count: number) => string;
  readonly badTlp: string;
  readonly badRating: string;
  readonly indexRebuilt: (entries: number, folder: string) => string;
  readonly badCheck: string;
  readonly checkReady: (label: string) => string;
  readonly checkMissing: string;
  readonly checkOff: string;
  readonly checkResult: (pdf: string, pdfa3: string) => string;
  readonly checkFailed: string;
  readonly incompleteFolder: (name: string) => string;
  readonly badTimeServer: string;
  readonly badTsa: string;
  readonly badTsaAuth: string;
  readonly secretRead: (ref: string) => string;
  readonly stampQualified: (level: 'verified-by-trusted-list' | 'stated-by-authority' | 'stated-by-user' | 'no', detail: string) => string;
  readonly trustedListOff: string;
  readonly networkSaved: (network: NetworkEvidence) => string;
  readonly tdmInfo: (tdm: TdmEvidence) => string;
  readonly referencesHeader: string;
  readonly referenceLine: (name: string, asOf: string | undefined, checkedAt: string) => string;
  readonly referencesOverdue: (names: readonly string[]) => string;
  readonly secretProblem: (reason: 'not-found' | 'unsupported' | 'failed' | 'bad-user' | 'bad-cert', ref: string) => string;
  readonly clockSynced: (method: 'nts' | 'ntp', server: string, offsetMs: number) => string;
  readonly clockSystem: (reason: string) => string;
  readonly clockOff: string;
  readonly stampOk: (authority: string, time: string) => string;
  readonly stampFailed: (reasons: string) => string;
  readonly stampOff: string;
  readonly stampGap: (minutes: number) => string;
  readonly pageChanged: string;
  readonly chromeSandbox: string;
  readonly articleOff: string;
  readonly articleUnavailable: (reason: string) => string;
  readonly articleSaved: (identifiers: number) => string;
  readonly articleMissing: (reason: string) => string;
  readonly extrasSaved: (roles: readonly string[], bytes: number) => string;
  readonly captureNote: (note: CaptureNote) => string;
  readonly waczEmpty: string;
  readonly badBundle: string;
  readonly badTopic: string;
  readonly badTag: string;
  readonly badCollector: string;
  readonly badWaczKey: string;
  readonly badProfile: string;
  readonly badCase: string;
  readonly badSearch: string;
  readonly badProxy: string;
  readonly proxyReady: (proxy: string) => string;
  readonly proxyMissing: (proxy: string, reason: string) => string;
  readonly clockOffProxy: string;
  readonly clockDirect: string;
  readonly directPathRisk: string;
  readonly plainShareWritten: (file: string) => string;
  readonly caseResealed: (dir: string, count: number) => string;
  readonly caseRekeyed: (from: string, to: string, members: number, mayDelete: boolean) => string;
  readonly caseKeyFilesWritten: (file: string, publicFile: string, kind: string) => string;
  readonly keyProblem: (reason: 'no-mceliece' | 'mceliece-failed' | 'bad-key' | 'no-way', detail: string) => string;
  readonly highRiskNeedsCase: string;
  readonly diskEncryption: (state: 'off' | 'unknown') => string;
  readonly workLeft: (folder: string) => string;
  readonly caseMismatch: string;
  readonly caseFingerprint: (fp: string) => string;
  readonly signatureValid: (fp: string, seq: number, captures: number, source: 'given' | 'pinned' | 'first-contact' | 'none') => string;
  /** "before": case.json says the case is from before signatures existed. "oldFormat": a case of version 0.18, which can take no signing key. */
  readonly signatureNone: (before: boolean, oldFormat: boolean) => string;
  readonly signatureProblem: (code: string, detail: string | undefined) => string;
  readonly caseReplacedAt: string;
  readonly replacePinNeedsFingerprint: string;
  readonly signedRecipients: (names: string) => string;
  readonly pinFileDamaged: (file: string) => string;
  readonly confirmedCapture: (captureId: string, at: string, stamped: boolean) => string;
  readonly pinNotStored: (file: string, why: string) => string;
  /** The same after a signed register line of an unencrypted case. */
  readonly casePinNotStored: (file: string, why: string) => string;
  /** The encrypted case is done, but the state of the unencrypted one could not be remembered. */
  readonly encryptPinNotStored: (file: string, why: string) => string;
  /** "case check": the case is not the one this device remembers. */
  readonly caseNotRemembered: (kind: 'rolled-back' | 'other-fingerprint') => string;
  /** "case check": known as signed, but there is no signing key. */
  readonly caseKeyMissing: string;
  /** "case check": the remembered states cannot be read. */
  readonly casePinsUnreadable: (file: string) => string;
  /** What a device that has no remembered state of the case should compare. */
  readonly caseStateToCompare: (seq: number, at: string, registered: readonly string[], revoked: readonly string[]) => string;
  /** At the end of a command: a lock file of its own could not be removed. */
  readonly lockLeft: (file: string) => string;
  readonly pendingFinished: (outcome: 'finished' | 'dropped', signed: boolean) => string;
  /** A step was finished whose files were not all as the seal had them. */
  readonly stepReplaced: (files: readonly string[]) => string;
  /** Adding a signing key was finished later: nobody has compared the new fingerprint yet. */
  readonly stepUnconfirmed: string;
  /** A journal still lies in the case. */
  readonly stepWaiting: (step: { readonly wait: StepWait; readonly kind?: 'resealed' | 'signing-key'; readonly staged: readonly string[]; readonly unreadable?: boolean }, state: CaseState) => string;
  /** The case is not whole, but another run is at work. */
  readonly checkPreliminary: string;
  readonly destroyUnsigned: (why: string) => string;
  readonly openReplacedWarning: string;
  readonly rekeyNewFingerprint: string;
  readonly openSignatureWarning: (code: string) => string;
  readonly caseSigned: (fp: string, newKey: boolean, confirmed: number) => string;
  readonly fingerprintConflict: string;
  readonly caseRolledBack: string;
  readonly caseUnsignedRefused: string;
  readonly caseUnsigned: string;
  readonly caseNeedsFingerprint: string;
  readonly casePinnedFirst: (fp: string) => string;
  readonly casePinned: (fp: string) => string;
  readonly sharesTogether: (k: number) => string;
  readonly caseRecipientPq: string;
  readonly plainLeftovers: (folders: string) => string;
  readonly unlistedFiles: (names: string) => string;
  readonly caseEncrypted: (target: string, members: number, files: number, shares: string | undefined) => string;
  readonly caseOpenedPlain: (target: string, members: number) => string;
  readonly sealOk: (members: number, events: number, root: string, stamped: number) => string;
  readonly caseKeyWritten: (file: string, recipient: string) => string;
  readonly cryptProblem: (reason: 'bad-recipient' | 'weak-passphrase' | 'no-key' | 'wrong-key' | 'bad-share' | 'not-encrypted' | 'exists' | 'broken' | 'age-program' | 'destroyed' | 'not-confirmed' | 'old-format' | 'needs-shares' | 'work-left' | 'not-anchored' | 'signing-key-swapped' | 'state-changed' | 'signature' | 'pin-store' | 'locked' | 'device-findings' | 'register-unconfirmed' | 'register-working-copy' | 'register-not-anchored' | 'changed-meanwhile' | 'original-changed' | 'shares-inside' | 'shares-folder' | 'target-inside' | 'temp-folder' | 'step-waiting', detail: string) => string;
  readonly destroyStamped: (time: string) => string;
  readonly destroyStampFailed: string;
  readonly destroyUnfinished: string;
  readonly caseDestroyed: (dir: string, count: number) => string;
  readonly sealDestroyed: (at: string, stampedAt: string | undefined, members: number) => string;
  readonly caseDone: (action: string, seq: number, members: number, root: string) => string;
  readonly caseOpened: (dir: string, caseId: string) => string;
  readonly casePrivateRecordLeft: (capture: string) => string;
  readonly casePrivateRecordInPlainCase: string;
  readonly caseStamped: (seq: number, time: string) => string;
  readonly caseStampFailed: (seq: number) => string;
  readonly caseProblem: (reason: 'not-a-case' | 'exists' | 'broken' | 'bad-capture' | 'not-found' | 'duplicate' | 'no-handover' | 'which-handover' | 'bad-device' | 'confirm-device' | 'legacy' | 'encrypted' | 'incomplete' | 'not-intact' | 'special-file' | 'storage-findings' | 'move-failed' | 'work-changed' | 'foreign-left' | 'unmarked' | 'marker-unknown' | 'key-share' | 'step-damaged' | 'sign-first' | 'moved-already' | 'maybe-saved' | 'not-passed' | 'unreadable' | 'newer-steps' | 'move-encrypted' | 'foreign-entry' | 'not-real' | 'key-share-move', detail: string, entry?: MaybeSavedEntry) => string;
  readonly plainSignProblem: (reason: 'weak-passphrase' | 'wrong-passphrase' | 'no-key' | 'has-key' | 'damaged' | 'needs-passphrase' | 'cut-short' | 'key-field-removed' | 'finish-later' | 'init-cut-short' | 'init-key-left', detail: string) => string;
  readonly plainSigned: (fingerprint: string, seq: number, created: boolean) => string;
  readonly caseDeviceAdded: (seq: number, fingerprint: string) => string;
  readonly caseDeviceRevoked: (seq: number, deviceId: string) => string;
  /** "case device" on a plain case without --signing-passphrase. */
  readonly caseDeviceNeedsPassphrase: string;
  /** An event "case open" wrote into the encrypted case before opening it. */
  readonly caseOpenRecorded: (action: string, seq: number) => string;
  /** After a recorded opening failed: no copy; the reason follows on the next line. */
  readonly caseOpenNoCopy: (target: string) => string;
  /** After a recorded opening was stopped by a signal: no copy, and no reason follows. */
  readonly caseOpenStoppedNoCopy: (target: string) => string;
  /** On a stop signal: entries in the target that are not provably the tool's own stay and are named; the marker stays, too. */
  readonly caseStopLeft: (target: string, left: readonly string[]) => string;
  /** On a stop signal: taking back could not finish, the marker stays. */
  readonly caseStopIncomplete: (target: string) => string;
  /** On a stop signal: something may be left, and the marker is missing. */
  readonly caseStopUnmarked: (target: string, left: readonly string[]) => string;
  /** On a stop signal: something may be left, and the marker could not be checked. */
  readonly caseStopMarkerUnknown: (target: string, left: readonly string[]) => string;
  /** The storage folder of a case stored in OCFL is gone. */
  readonly caseStorageMissing: (folder: string) => string;
  readonly caseOpenMaybeRecorded: (source: string) => string;
  readonly chainLeftoversSetAside: (files: readonly string[]) => string;
  /** "case open" could not write its event (why: reason and detail, not translated). "oldFormat": a case of version 0.18, which never takes such a record. */
  readonly caseOpenNotRecorded: (why: string, oldFormat: boolean) => string;
  /** Key-holder events of an encrypted case get no time-stamp of their own. */
  readonly caseEventNotStamped: string;
  /** "case rekey" on a case that cannot take a signed line. */
  readonly rekeyOldNotRecorded: string;
  readonly rekeyOldNotWritable: (dir: string, code: string) => string;
  readonly rekeyOldFailed: (dir: string, detail: string) => string;
  /** "fingerprint": that of the old case; without one this device cannot rekey it a second time, so nothing of that is advised. */
  readonly rekeyOriginalChanged: (dir: string, detail: string, fingerprint?: string) => string;
  readonly rekeyNotCompared: (dir: string) => string;
  /** "withoutNote": the original of a rekeyed case that has no note; "rekeyed": the device may know an older fingerprint. */
  readonly caseDoneStopped: (made: { readonly target: string; readonly fingerprint: string; readonly plainShares: readonly string[]; readonly rekeyed: boolean; readonly withoutNote?: string }) => string;
  readonly encryptNotPlaced: (detail: string) => string;
  /** The private folder with the plain case could not be removed after "case init", "case encrypt" or "case rekey". */
  readonly plainTextLeft: (folder: string, why: string) => string;
  /** The private folder with a copy of a PDF for the PDF/A check could not be removed. */
  readonly pdfCopyLeft: (folder: string, why: string) => string;
  readonly encryptLeft: (left: LeftOver, stopped: boolean) => string;
  /** The case log has no event. */
  readonly caseLogMissing: string;
  /** A step a stopped run left begun: what is saved, and what to do. */
  /** "signFirst": the case takes no step before "case sign" has finished its key. "several": more than one capture is stored but not in the log. */
  readonly caseBegun: (step: BegunPart, about: { readonly signFirst: boolean; readonly several: boolean }) => string;
  /** The files of a capture the log took in are gone. */
  readonly caseFilesLost: (captureId: string) => string;
  /** The log cannot be read, so the check ended there. */
  readonly caseRestUnchecked: string;
  readonly casePartlyChecked: (capture: string) => string;
  /** What to do if making the signing key was cut short. */
  readonly caseSignFirst: string;
  /** A working folder that could not be deleted. "stored": the step itself is stored. */
  readonly workFolderLeft: (folder: string, stored: boolean) => string;
  /** A step a stopped run left begun, finished by this command. */
  readonly caseFinishedFirst: (step: FinishedStep) => string;
  /** The signing key file cannot be used; "unchanged" if nothing else was found. */
  readonly caseSigningKeyFile: (state: SigningKeyFileState, unchanged: boolean) => string;
  readonly caseSigningKeyLinked: string;
  /** Key shares in a case, or places not searched for them: one text per line. */
  readonly caseKeyShares: (search: ShareSearch) => readonly string[];
  /** Key shares inside captures of a copy just made by "case open". */
  readonly openedKeyShares: (search: ShareSearch) => string;
  /** The command worked, but this device could not remember the case's state. */
  readonly stateNotRemembered: (dir: string) => string;
  /** A stop signal while a case was given its signing key. */
  readonly signStopped: (what: 'taken-back' | 'finish-later' | 'left', making: 'case' | 'key', dir: string) => string;
  readonly caseSignatures: (fingerprint: string, signedUpTo: number, unsignedAfter: number) => string;
  readonly caseSignatureProblem: (text: string) => string;
  /** A storage file finding with its kind, without indentation (for refusals). */
  readonly storageFinding: (kind: 'strange' | 'orphan', file: string) => string;
  /** A signature finding of a plain case, in this language where known. */
  readonly signatureFinding: (text: string) => string;
  readonly caseCheckFailedHint: string;
  readonly caseRegisterUnconfirmed: (seqs: readonly number[]) => string;
  readonly caseSignatureLeftovers: (n: number) => string;
  readonly caseFingerprintMismatch: (expected: string, found: string) => string;
  readonly caseCheckOk: (members: number, events: number, root: string, stamped: number) => string;
  readonly caseCheckBad: string;
  readonly caseCheckDetail: (kind: 'missing' | 'unlisted' | 'changed' | 'invalid' | 'stamps' | 'log' | 'custody' | 'storage' | 'strange' | 'orphan', detail: string) => string;
  readonly proofOk: (captureId: string, size: number, time: string | undefined, manifest: 'matches' | 'differs' | undefined) => string;
  readonly proofBad: (problem: CaseProofProblem | undefined, detail?: string) => string;
  readonly syncedFolder: (service: string, where: string, refused: boolean) => string;
  readonly spotlightAdvice: string;
  readonly profileInfo: (level: ProtectionLevel, planned: readonly PlannedProtection[]) => string;
  readonly waczKeyWritten: (file: string, publicKey: string, sha256: string) => string;
  readonly waczKeyProblem: (reason: string) => string;
  readonly waczSigned: (sha256: string) => string;
  readonly waczKeyRead: (ref: string) => string;
  readonly stampsExtra: (names: readonly string[], failed: readonly string[]) => string;
  readonly waczSignatureLine: (file: string, status: 'valid' | 'invalid', detail: string) => string;
  readonly extraStampLine: (file: string, status: 'valid' | 'invalid', detail: string) => string;
  readonly badAction: string;
  readonly custodyAdded: (seq: number, action: string, file: string) => string;
  readonly custodyProblem: (reason: 'no-chain' | 'broken' | 'no-manifest' | 'no-handover' | 'which-handover' | 'bad-result', detail: string) => string;
  readonly custodyCaseHead: (seq: number) => string;
  readonly receiptWritten: (file: string) => string;
  readonly custodyListHeader: (file: string) => string;
  readonly custodyListRow: (seq: number, at: string, action: string, who: string, detail: string, stamps: number) => string;
  readonly custodyOpen: (seqs: readonly number[]) => string;
  readonly custodyUnlinked: (seqs: readonly number[]) => string;
  readonly custodyExtraInvalid: (count: number) => string;
  readonly caseAddEncrypted: string;
  readonly caseExtraInvalid: (count: number) => string;
  readonly caseChainStampsInvalid: (count: number) => string;
  readonly sealDeviceFindings: (count: number) => string;
  readonly stampMissingDone: (stamped: readonly number[], failed: readonly number[]) => string;
  readonly caseOpenHandovers: (seqs: readonly number[]) => string;
  readonly caseRoleHint: (captureId: string | undefined, seq: number, kind: 'not-assigned' | 'no-actor', actor: string, role: string) => string;
  readonly caseRolesNote: string;
  readonly badDevice: string;
  readonly deviceCreated: (deviceId: string, fingerprint: string, folder: string) => string;
  readonly deviceShown: (deviceId: string, fingerprint: string, file: string) => string;
  readonly deviceNone: (folder: string) => string;
  readonly deviceExported: (file: string, fingerprint: string) => string;
  readonly deviceProblem: (reason: 'exists' | 'none' | 'weak-passphrase' | 'wrong-passphrase' | 'damaged' | 'bad-file', detail: string) => string;
  readonly deviceLocked: string;
  readonly deviceNotRegistered: string;
  readonly custodyDeviceSigned: (lines: number, deviceId: string, fingerprint: string) => string;
  readonly caseMigrated: (from: string, to: string, members: number, events: number) => string;
  readonly caseZipIgnored: string;
  readonly caseDevices: (registered: number, revoked: number, signedLines: number) => string;
  readonly caseDeviceUnregistered: (deviceId: string, fingerprint: string) => string;
  readonly caseDeviceProblem: (text: string) => string;
  readonly caseChainNotContinued: (capture: string, kind: 'none' | 'broken') => string;
  /** "maybeSaved": storing failed when the log may already have held the event. */
  readonly custodyCaseFailed: (detail: string, maybeSaved: boolean, why?: 'unreadable' | 'newer-steps') => string;
  readonly receiptRefused: (file: string) => string;
  readonly custodyLate: (valid: number, invalid: number) => string;
  readonly custodyInfo: (events: number, stamped: number, lastStampedAt: string | undefined) => string;
  readonly custodyStamped: (seq: number, time: string, sha256: string) => string;
  readonly custodyStampFailed: (seq: number) => string;
  readonly privateInfo: (state: 'matches' | 'differs' | 'not-present') => string;
  readonly stampSummaryInconsistent: (detail: string) => string;
  readonly validating: (folders: number, pdfa: boolean) => string;
  readonly folderOk: (id: string, files: number, stampedAt: string | undefined) => string;
  readonly folderBad: (id: string) => string;
  readonly folderDetail: (kind: 'missing' | 'changed' | 'unlisted' | 'stamp' | 'pdfa' | 'pdfa-error' | 'manifest' | 'custody', detail: string) => string;
  readonly checkAborted: string;
  readonly validateSummary: (ok: number, bad: number) => string;
  readonly noFolders: (path: string) => string;
  readonly waczSkipped: (count: number) => string;
}

/**
 * What: Formats a size in megabytes with one decimal.
 * Why: Archive files can be large; users should see it.
 * Security/quality: Pure helper; the decimal mark follows the language.
 */
function megabytes(bytes: number, comma: boolean): string {
  const text = `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return comma ? text.replace('.', ',') : text;
}

/** Names of the extra files, per language. */
const EXTRA_NAMES = {
  de: { mhtml: 'MHTML', screenshot: 'Bildschirmfoto', wacz: 'Web-Archiv (WACZ)' },
  en: { mhtml: 'MHTML', screenshot: 'screenshot', wacz: 'web archive (WACZ)' },
} as const;

/**
 * What: Lists the extra files by name.
 * Why: Shared by both languages.
 * Security/quality: Unknown roles are shown as given.
 */
function extraList(roles: readonly string[], lang: 'de' | 'en'): string {
  return roles.map((r) => EXTRA_NAMES[lang][r as keyof (typeof EXTRA_NAMES)['de']] ?? r).join(', ');
}

/**
 * What: Formats a clock offset in seconds with sign and three decimals.
 * Why: Users see how far their computer clock is off.
 * Security/quality: Pure helper; the decimal mark follows the language.
 */
function seconds(ms: number, comma: boolean): string {
  const text = `${ms >= 0 ? '+' : '−'}${Math.abs(ms / 1000).toFixed(3)} s`;
  return comma ? text.replace('.', ',') : text;
}

/**
 * What: Puts the German name of the case log in place of the English
 *   label "case log:" in a list of storage files.
 * Why: The storage functions name files in English (also for JSON output);
 *   German text must not show the English label.
 * Security/quality: Only the label is replaced; file names stay as they are.
 */
function deLabels(detail: string): string {
  return detail.replace(/(^|, )case log: /gu, '$1Akten-Protokoll: ');
}

/** What a case log line records, as the user reads it. */
const CASE_ACTIONS: Readonly<Record<'de' | 'en', Readonly<Record<string, string>>>> = {
  de: { opened: 'angelegt', added: 'Beleg aufgenommen', removed: 'Austragen vermerkt', note: 'Notiz vermerkt', custody: 'Verwahrkette fortgesetzt', 'handed-over': 'Übergabe vermerkt', received: 'Empfang vermerkt', 'role-assigned': 'Rolle zugewiesen', 'role-revoked': 'Rolle entzogen', 'device-added': 'Gerät eingetragen', 'device-revoked': 'Gerät gesperrt' },
  en: { opened: 'opened', added: 'capture taken in', removed: 'removal recorded', note: 'note recorded', custody: 'chain of custody continued', 'handed-over': 'hand-over recorded', received: 'receipt recorded', 'role-assigned': 'role assigned', 'role-revoked': 'role taken away', 'device-added': 'device registered', 'device-revoked': 'device revoked' },
};

/** What a line of a chain of custody records, as the user reads it. */
const CUSTODY_ACTIONS: typeof CASE_ACTIONS = {
  de: { captured: 'erfasst', validated: 'geprüft', exported: 'exportiert', 'handed-over': 'übergeben', received: 'empfangen', copied: 'kopiert', 'redacted-copy': 'geschwärzte Kopie', deleted: 'gelöscht', note: 'Notiz' },
  en: { captured: 'captured', validated: 'checked', exported: 'exported', 'handed-over': 'handed over', received: 'received', copied: 'copied', 'redacted-copy': 'redacted copy', deleted: 'deleted', note: 'note' },
};

/**
 * What: The kind of a saved line in the user's language.
 * Why: The check and the writing commands name steps that were cut short.
 * Security/quality: The kind is text from the case. Only known words are
 *   shown, so nothing in a case can write to the terminal this way.
 */
function kindOf(names: typeof CASE_ACTIONS, lang: 'de' | 'en', action: string | undefined): string {
  const known = names[lang];
  return action !== undefined && Object.hasOwn(known, action) ? (known[action] as string) : lang === 'de' ? 'unbekannte Art' : 'unknown type';
}

/** German words for the findings that a signature or a signing key is missing. */
const SIGNATURE_FINDINGS_DE: ReadonlyMap<string, string> = new Map([
  ['the case has a signing key but no valid signature: signatures are missing or were removed', 'Signaturen fehlen oder wurden entfernt. Nicht signieren, bevor Sie mit einer vertrauenswürdigen Kopie verglichen haben.'],
  ['there is a signing key file, but case.json names no signing key: the key was removed, or giving the case a key was cut short', 'Es gibt eine Schlüsseldatei (casekey/signing.age), aber case.json nennt keinen Signaturschlüssel. Entweder wurde die Signatur entfernt, oder das Anlegen des Schlüssels wurde abgebrochen. Nicht signieren, bevor Sie mit einer vertrauenswürdigen Kopie verglichen haben.'],
  [KEY_WITHOUT_EVENT, 'Es gibt eine Schlüsseldatei, aber kein Ereignis. Entweder fehlen Dateien der Akte, oder das Anlegen wurde abgebrochen. Nur wenn die Akte sicher nie benutzt wurde: Legen Sie sie in einem neuen Ordner neu an.'],
]);

/** The same findings in English, with what to do; the recorded ones name the causes only. */
const SIGNATURE_FINDINGS_EN: ReadonlyMap<string, string> = new Map([
  ['the case has a signing key but no valid signature: signatures are missing or were removed', 'Signatures are missing or were removed. Do not sign the case before you have compared it with a trusted copy.'],
  ['there is a signing key file, but case.json names no signing key: the key was removed, or giving the case a key was cut short', 'There is a key file (casekey/signing.age), but case.json names no signing key. Either the signature was removed, or making the key was interrupted. Do not sign the case before you have compared it with a trusted copy.'],
  [KEY_WITHOUT_EVENT, 'There is a signing key file but no event. Either files of the case are missing, or making the case was cut short. Only if the case was surely never used: make it anew in a new folder.'],
]);

/**
 * What: English words for a signature finding.
 * Why: The recorded finding names the causes only; the user also needs to
 *   know what to do, and what not to do.
 * Security/quality: A finding without words of its own stays as recorded.
 */
const enSignatureFinding = (text: string): string => SIGNATURE_FINDINGS_EN.get(text) ?? text;

/**
 * What: The findings behind a refusal, each in the user's words.
 * Why: A refusal can join several findings in one detail.
 * Security/quality: Parts that are no known finding stay as they are.
 */
const findingsIn = (detail: string, words: (text: string) => string): string => detail.split('; ').map(words).join('; ');

/** What to do if making the signing key may have been cut short. */
const SIGN_FIRST = {
  de: 'Haben Sie gerade `case sign` oder `case init` gestartet, und wurde der Befehl abgebrochen? Dann starten Sie zuerst `case sign` mit demselben Passwort noch einmal. Das stellt den Schlüssel fertig. Sonst signieren Sie nicht, bevor Sie die Akte mit einer vertrauenswürdigen Kopie verglichen haben.',
  en: 'Did you just run `case sign` or `case init`, and was it interrupted? Then first run `case sign` again with the same passphrase. It finishes the key. Otherwise do not sign before you have compared the case with a trusted copy.',
} as const;

/**
 * What: German words for the signature finding of a plain case that
 *   points to its signing key being taken out.
 * Why: The findings are recorded in English (also for the JSON output);
 *   this one tells the user something was tampered with, so it must be
 *   readable in German.
 * Security/quality: Numbers and file names are kept as found; any other
 *   finding is passed on unchanged rather than guessed at.
 */
function deSignatureFinding(text: string): string {
  const removed = /^case\.json names no signing key, but ([0-9]+) signature statement\(s\) exist \(was the key removed\?\)$/u.exec(text);
  if (removed !== null) return `case.json nennt keinen Signaturschlüssel, aber es gibt ${removed[1]} Signatur-Erklärung${removed[1] === '1' ? '' : 'en'}. Wurde der Schlüssel entfernt?`;
  return SIGNATURE_FINDINGS_DE.get(text) ?? text;
}

/** How the reason for a refused step begins if an encrypted case never got a signing key. */
const NO_SIGNING_KEY = 'this case has no signing key';

/**
 * What: The advice to give the encrypted cases found new keys, by name.
 * Why: At once if a share cannot be taken out again ("stored"); otherwise only
 *   if someone else already got the folder ("loose").
 * Security/quality: The user may have several cases; rekeying the wrong one
 *   would leave the exposed one open.
 */
const rekeyAdvice = {
  de: (search: ShareSearch): string => {
    const cases = caseIdsOf(search);
    const loose = search.captures.length === 0;
    if (cases.length > 1) return `${loose ? 'Hat schon jemand anderes diesen Ordner bekommen, bringen' : 'Bringen'} Sie jede dieser verschlüsselten Akten mit case rekey auf neue Schlüssel: ${cases.join(', ')}.`;
    return `${loose ? 'Hat schon jemand anderes diesen Ordner bekommen, bringen' : 'Bringen'} Sie die verschlüsselte Akte ${cases[0]} mit case rekey auf neue Schlüssel.`;
  },
  en: (search: ShareSearch): string => {
    const cases = caseIdsOf(search);
    const loose = search.captures.length === 0;
    if (cases.length > 1) return `${loose ? 'If someone else already got this folder, move' : 'Move'} each of these encrypted cases to new keys with case rekey: ${cases.join(', ')}.`;
    return `${loose ? 'If someone else already got this folder, move' : 'Move'} the encrypted case ${cases[0]} to new keys with case rekey.`;
  },
} as const;

/**
 * What: The identifiers of the cases a search found shares of, each once.
 * Why: One case can have shares of several keys.
 * Security/quality: The search only passes on identifiers of the right form.
 */
function caseIdsOf(search: ShareSearch): string[] {
  return [...new Set(search.groups.map((g) => g.caseId))];
}

/**
 * What: Said of files that look like shares but do not name a valid case.
 * Why: Their value may be good all the same, and only the user can know which
 *   case they open.
 * Security/quality: No case is guessed at.
 */
const unknownCase = {
  de: (files: readonly string[]): string => `Zu welcher Akte diese Teile gehören, ist nicht erkennbar: ${files.join(', ')}. Wissen Sie, zu welcher Akte sie gehören, und hat schon jemand anderes diesen Ordner bekommen, bringen Sie diese Akte mit case rekey auf neue Schlüssel.`,
  en: (files: readonly string[]): string => `It cannot be told which case these shares belong to: ${files.join(', ')}. If you know which case they belong to, and someone else already got this folder, move that case to new keys with case rekey.`,
} as const;

/**
 * What: The same as "unknownCase", said when a case is opened.
 * Why: The folder of the opened case is new and nobody got it yet; what
 *   someone else may have is the case or the capture.
 * Security/quality: No case is guessed at.
 */
const unknownCaseOpened = {
  de: (files: readonly string[]): string => `Zu welcher Akte diese Teile gehören, ist nicht erkennbar: ${files.join(', ')}. Wissen Sie, zu welcher Akte sie gehören, und hat schon jemand anderes diese Akte oder den Beleg bekommen, bringen Sie die Akte, zu der die Teile gehören, mit case rekey auf neue Schlüssel.`,
  en: (files: readonly string[]): string => `It cannot be told which case these shares belong to: ${files.join(', ')}. If you know which case they belong to, and someone else already got this case or the capture, move the case the shares belong to to new keys with case rekey.`,
} as const;

/**
 * What: The advice on new keys as one block; nothing if nothing was found.
 * Why: Shares with details that are not valid may open another case than the
 *   ones that were recognised, so both kinds get their advice.
 * Security/quality: Says what the old shares still open, once and last.
 */
function rekeyLines(search: ShareSearch, lang: 'de' | 'en'): string[] {
  const advice = [...(search.groups.length > 0 ? [rekeyAdvice[lang](search)] : []), ...(search.lookalikes.length > 0 ? [unknownCase[lang](search.lookalikes)] : [])];
  return advice.map((text, i) => `        ${text}${i === advice.length - 1 ? SHARES_REKEY[lang] : ''}`);
}

/**
 * What: The place of a damaged step and what is wrong there, in the user's
 *   language.
 * Why: The storage names both in English (also for JSON output).
 * Security/quality: Only the known endings are replaced; anything else stays
 *   as found rather than being guessed at.
 */
function stepDamage(detail: string, lang: 'de' | 'en'): string {
  const words = { changed: { de: 'verändert', en: 'changed' }, missing: { de: 'fehlt', en: 'missing' } } as const;
  const whole = detail.replace(/: (inventory\.json) missing$/u, '/$1: missing').replace(/: (inventory\.json\.sha256) does not match$/u, '/$1: changed');
  const known = /^(.*): (changed|missing)$/su.exec(whole);
  return known === null ? detail : `${known[1]} (${words[known[2] as 'changed' | 'missing'][lang]})`;
}

/**
 * What: Says which line may be saved already, and where to look before the
 *   command is run again.
 * Why: "case check" names the lines of the case log; a chain of custody is
 *   listed by "custody".
 * Security/quality: The kind of the line is one of the known words only.
 */
function maybeSaved(entry: MaybeSavedEntry | undefined, lang: 'de' | 'en'): string {
  if (entry === undefined) {
    return lang === 'de'
      ? 'Der Eintrag ist vielleicht schon gespeichert. Wiederholen Sie den Befehl nicht, sonst steht er vielleicht doppelt da. Starten Sie zuerst case check.'
      : 'The entry may already be saved. Do not run the command again, or it may be there twice. Run case check first.';
  }
  const kind = kindOf(entry.part === 'log' ? CASE_ACTIONS : CUSTODY_ACTIONS, lang, entry.action);
  if (entry.part === 'log') {
    return lang === 'de'
      ? `Ereignis ${entry.seq} (${kind}) ist vielleicht schon gespeichert. Wiederholen Sie den Befehl nicht, sonst steht es vielleicht doppelt im Protokoll. Starten Sie zuerst case check.`
      : `Event ${entry.seq} (${kind}) may already be saved. Do not run the command again, or it may be in the log twice. Run case check first.`;
  }
  return lang === 'de'
    ? `Zeile ${entry.seq} der Verwahrkette (${kind}) ist vielleicht schon gespeichert. Wiederholen Sie den Befehl nicht, sonst steht sie vielleicht doppelt da. Sehen Sie zuerst nach: custody "${entry.capture ?? ''}" --list`
    : `Line ${entry.seq} of the chain of custody (${kind}) may already be saved. Do not run the command again, or it may be there twice. Look first: custody "${entry.capture ?? ''}" --list`;
}

/** Why a signing key that looks removed is not finished; recorded in English. */
const KEY_REMOVED: ReadonlyArray<{ readonly found: string; readonly de: string; readonly en: string }> = [
  { found: 'the key file is gone, too', de: 'Auch die Schlüsseldatei fehlt.', en: 'The key file is gone, too.' },
  { found: 'the statements are not those of a key just made', de: 'Die Erklärungen in der Akte sind nicht die eines gerade angelegten Schlüssels.', en: 'The statements in the case are not those of a key that was just made.' },
  { found: 'the case has device register lines', de: 'Im Protokoll stehen Zeilen des Geräte-Registers.', en: 'The log has device register lines.' },
  { found: 'the statement was not made with this key', de: 'Die Erklärung wurde nicht mit diesem Schlüssel gemacht, oder sie ist beschädigt.', en: 'The statement was not made with this key, or it is damaged.' },
  { found: 'the statement is not about the last line', de: 'Die Erklärung passt nicht zum Stand dieser Akte.', en: 'The statement does not fit the state of this case.' },
  { found: 'case.json is not the one that was signed', de: 'case.json ist nicht die Fassung, die signiert wurde.', en: 'case.json is not the version that was signed.' },
  { found: 'the case does not continue the state this device saw last (rolled back, replaced or other key)', de: 'Die Akte passt nicht zu dem Stand, den dieses Gerät zuletzt gesehen hat: Sie wurde zurückgedreht oder ersetzt, oder sie hat einen anderen Schlüssel.', en: 'The case does not continue the state this device saw last: it was rolled back or replaced, or it has another key.' },
];

/**
 * What: The case folder and, as a sentence, why its key is not finished.
 * Why: The reason can be a warning of its own, such as a rolled-back case.
 * Security/quality: A reason that is not known is passed on unchanged.
 */
function keyRemoved(detail: string, lang: 'de' | 'en'): string {
  const known = KEY_REMOVED.find((k) => detail.endsWith(`: ${k.found}`));
  if (known === undefined) return detail;
  return `${detail.slice(0, -known.found.length - 2)}. ${lang === 'de' ? 'Grund' : 'Reason'}: ${known[lang]}`;
}

/** How many shares were found and how many open the case, with a warning if these are enough. */
const SHARE_COUNT = {
  de: (g: ShareGroup): string => `vorhanden: ${g.parts}, nötig: ${g.needed}.${g.enough ? ' Zusammen könnten sie die Akte öffnen.' : ''}`,
  en: (g: ShareGroup): string => `found: ${g.parts}, needed: ${g.needed}.${g.enough ? ' Together they could open the case.' : ''}`,
} as const;

/**
 * What: Says that something else lies in the place of a file or folder of a
 *   case: a link, a special file, or a folder in place of a file.
 * Why: Commands on a case and the search in it say the same.
 * Security/quality: Names paths only.
 */
export const NOT_REAL: Readonly<Record<Locale, (detail: string) => string>> = {
  de: (detail) => `Hier muss eine echte Datei oder ein echter Ordner der Akte liegen. Dort liegt aber etwas anderes, zum Beispiel ein Link oder ein Ordner statt einer Datei: ${detail}. Der Inhalt gehört damit nicht sicher zur Akte. Löschen Sie nichts. Vergleichen Sie die Akte mit einer anderen Kopie, oder holen Sie sie aus einer Sicherung.`,
  en: (detail) => `There must be a real file or folder of the case here. But there is something else, for example a link, or a folder in place of a file: ${detail}. So the content is not safely part of the case. Delete nothing. Compare the case with another copy, or restore it from a backup.`,
};

/** Said of a folder whose case.json names no encryption, but which holds entries of the encrypted layout. */
const CASE_MISMATCH = {
  de: 'case.json passt nicht zum Ordner: Er enthält Dateien einer verschlüsselten Akte. Jemand könnte case.json geändert haben. Nichts wurde geschrieben.',
  en: 'case.json does not match the folder: it holds files of an encrypted case. Someone may have changed case.json. Nothing was written.',
} as const;

/** What new keys do for a case, and what they do not help against. */
const SHARES_REKEY = {
  de: ' Die alten Teile öffnen dann die neue Akte nicht. Die alte verschlüsselte Akte und jede Kopie davon öffnen sie weiter: Prüfen Sie die neue Akte, und löschen Sie danach die alte überall (case destroy). Schon weitergegebene Kopien lassen sich so nicht schützen.',
  en: ' The old shares then do not open the new case. They still open the old encrypted case and every copy of it: check the new case, then delete the old one everywhere (case destroy). Copies you already passed on cannot be protected this way.',
} as const;

/** German words for device findings; longer phrases come first. */
const DEVICE_FINDINGS_DE: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bcase log event (\d+)/gu, 'Akten-Protokoll, Ereignis $1'],
  [/(\S) event (\d+)/gu, '$1, Ereignis $2'],
  [/\bevent (\d+)/gu, 'Ereignis $1'],
  [/signed with a key other than the registered one/gu, 'mit einem anderen als dem eingetragenen Schlüssel signiert'],
  [/signed by a revoked device after its revocation/gu, 'von einem gesperrten Gerät nach der Sperre signiert'],
  [/signed by a revoked device, and no time-stamp shows it was before the revocation/gu, 'von einem gesperrten Gerät signiert, und kein Zeitstempel zeigt, dass es vor der Sperre war'],
  [/device signature missing/gu, 'Gerätesignatur fehlt'],
  [/device signature not valid/gu, 'Gerätesignatur ungültig'],
  [/device record missing/gu, 'Geräteeintrag fehlt'],
  [/bad device/gu, 'ungültige Geräteangabe'],
];

/**
 * What: German words for findings about device signatures.
 * Why: The findings are recorded in English (also for the JSON output);
 *   German text must say in German why a case is refused.
 * Security/quality: Numbers and capture names are kept; a phrase that is
 *   not known is passed on unchanged rather than guessed at.
 */
function deDeviceFinding(text: string): string {
  return DEVICE_FINDINGS_DE.reduce((t, [from, to]) => t.replace(from, to), text);
}

/**
 * What: German words for the sign that a case once was signed.
 * Why: Shown behind the message about the removed signing key.
 * Security/quality: File names and any other detail stay as found.
 */
function deSigningTrace(detail: string): string {
  return detail.replace(/^seal line (\d+): /u, 'Siegelzeile $1: ').replace(/: reason /u, ': Grund ').replace(/: deviceFindings$/u, ': Zahl der Gerätebefunde').replace(/: chainInvalid$/u, ': Zahl unpassender Zeitstempel');
}

const de: CliMessages = {
  usage: [
    'Aufruf: print-to-pdf [Optionen] <linkliste.txt>',
    '        print-to-pdf [Optionen] -        (Liste von der Standardeingabe)',
    '        print-to-pdf index [Ordner]      (index.jsonl neu aufbauen)',
    '        print-to-pdf validate <Ordner>   (Beleg-Ordner nachprüfen)',
    '        print-to-pdf custody <Beleg> --action <Art> [--to <Ziel>] [--actor <Name> [--role <Rolle>]] [--note <Text>]',
    '                        [--location <Ort>] [--event <n>] [--result-file <Datei> | --result-capture <Beleg>] [--receipt <Datei>]',
    '                                         (Ereignis an die Verwahrkette anhängen; Empfang antwortet auf eine Übergabe)',
    '        print-to-pdf custody <Beleg> --list          (Verwahrkette als Tabelle)',
    '        print-to-pdf custody <Beleg> --stamp-missing (fehlende Zeitstempel nachholen)',
    '        print-to-pdf device init|show|export <Datei> --device-passphrase keychain:<Name>  (Geräteschlüssel)',
    '        print-to-pdf wacz-key <Datei>    (neuen Schlüssel zum Signieren von WACZ anlegen)',
    '        print-to-pdf case init <Akte> [--title <Titel>] [--recipient … | --passphrase … | --shares …] [--signing-passphrase <Verweis>]',
    '                        (neue Akte anlegen; mit Schlüssel gleich verschlüsselt; --signing-passphrase nur bei unverschlüsselten Akten)',
    '        print-to-pdf case add <Akte> <Beleg-Ordner …> [--private-record]  (Belege als Kopie aufnehmen; private Aufzeichnung nur mit Option)',
    '        print-to-pdf case remove <Akte> <Beleg> --note <Grund> (Austragen vermerken)',
    '        print-to-pdf case note <Akte> --note <Text>          (Notiz ins Akten-Protokoll)',
    '        print-to-pdf case hand-over <Akte> --to <Empfänger> [--location <Ort>]  (Übergabe der Akte vermerken)',
    '        print-to-pdf case receive <Akte> [--event <n>] [--location <Ort>]  (Empfang der Akte vermerken; --event = Nummer der Übergabe)',
    '        print-to-pdf case role <Akte> --actor <Name> --role <Rolle> [--revoke]  (Rolle zuweisen oder entziehen)',
    '        print-to-pdf case device <Akte> add <Geräte-Datei> --confirm <Fingerabdruck> [--device-kind <Art,…>] [--label <Name>] [--to <Eigentümer>]',
    '        print-to-pdf case device <Akte> revoke <Geräte-Kennung> [--reason lost|retired|compromised|other]',
    '                        (Geräteregister; offene Akten mit --signing-passphrase, verschlüsselte mit ihrem Schlüssel)',
    '        print-to-pdf case check <Akte>                       (Akte vollständig prüfen)',
    '        print-to-pdf case migrate <alte Akte> <neuer Ordner> [--signing-passphrase <Verweis>]  (ältere Akte in die OCFL-Ablage umziehen; Passwort nur bei signierten Akten)',
    '        print-to-pdf case prove <Akte> <Beleg> [--event <n>] > beweis.json',
    '        print-to-pdf case verify-proof <beweis.json> [<Beleg-Ordner>]',
    '        print-to-pdf case keygen <Datei>                     (neuer Post-Quanten-Schlüssel)',
    '        print-to-pdf case encrypt <Akte> <Ziel> --recipient <Empfänger|Datei> [--passphrase <Verweis>]',
    '                        [--case-fingerprint <Fingerabdruck>] [--despite-device-findings]',
    '                        [--shares <k> --holder <Empfänger> … --variant A|B]',
    '        print-to-pdf case reseal <verschl. Akte> --passphrase <Verweis> | --share <Datei> …',
    '                        (angehängte Belege auch an den Akten-Schlüssel binden)',
    '        print-to-pdf case rekey <verschl. Akte> <Ziel> (Schlüssel zum Öffnen) --recipient … | --new-passphrase …',
    '                        (neu verschlüsseln; auch von Format 1 nach 2)',
    '        print-to-pdf case sign <verschl. Akte> (Schlüssel)   (öffentlichen Stand signieren; Fingerabdruck)',
    '        print-to-pdf case sign <Akte> --signing-passphrase <Verweis>  (offene Akte: Signaturschlüssel anlegen bzw. Stand signieren)',
    '        print-to-pdf case destroy <verschl. Akte> --confirm <Kennung> [--share <Datei> … | --key-file …] [--note <Grund>]',
    '                        (endgültig löschen durch Vernichten der Schlüssel; der Grund bleibt ohne Schlüssel lesbar)',
    '        print-to-pdf case open <verschl. Akte> <Ziel> --identity <Verweis> | --passphrase <Verweis>',
    '                        | --share <Datei> … | --age-identity <Datei> [--location <Ort>]  (das Öffnen wird in der Akte vermerkt)',
    '        print-to-pdf case selectors <Akte> [list | add <Wert …> | remove <Wert …>]',
    '                        (Begriffe und Kennungen, deren Treffer markiert werden)',
    '        print-to-pdf case report <Akte> [--out <Datei.pdf>]   (Fallbericht als PDF/A)',
    '        print-to-pdf search "<Begriff>" [--case <Akte> | <Ordner …>] [--limit <n>]',
    '                        (Volltextsuche in Text, Titel und Kennungen)',
    '',
    'Speichert jede Adresse der Liste in einem eigenen Beleg-Ordner',
    '(Datum_Uhrzeit_Name__ptp) mit PDF/A-2, JSON-Datei, PDF/A-3 und manifest.json.',
    'Eine Adresse pro Zeile. Leere Zeilen und Zeilen mit # werden übersprungen.',
    '',
    'Optionen:',
    '  --timeout <Sekunden>  Zeitlimit je Seite (Standard: 60)',
    '  --lang <de|en>        Sprache für Ausgabe und PDF (Standard: aus LANG)',
    '  --profile <Stufe>     Schutzstufe: standard, elevated (erhöht), high-risk (hochrisiko);',
    '                        auch über PRINT_TO_PDF_PROFILE (Standard: standard)',
    '  --case <Akte>         direkt in eine Akte speichern (statt --out); jeder Beleg',
    '                        wird im Akten-Protokoll vermerkt; bei search: in dieser Akte suchen',
    '  --limit <n>           search: höchstens n Treffer zeigen (1–1000, Standard 50)',
    '  --allow-synced-folder auch in einen Cloud-Ordner speichern (iCloud, OneDrive …),',
    '                        den die Stufe sonst ablehnt',
    '  --case-fingerprint <Fingerabdruck>  Fingerabdruck der Akte (auf anderem Weg erhalten;',
    '                        beim Erfassen auf dem Gerät gemerkt); bei case encrypt der',
    '                        Fingerabdruck der unverschlüsselten, signierten Akte',
    '  --replace-pin         gemerkten Fingerabdruck durch den angegebenen ersetzen (z. B. nach rekey)',
    '  --add-signing-key     case sign: einer Akte aus 0.19 bis 0.21 einen Signaturschlüssel geben',
    '  --force-unsigned      case destroy: im Notfall auch ohne gültige Signatur löschen',
    '  --despite-device-findings  case encrypt: trotz Gerätebefunden verschlüsseln;',
    '                        ihre Zahl steht dann sichtbar im Siegel',
    '  --out, -o <Ordner>    Zielordner (Standard: ~/Downloads;',
    '                        auch über die Variable PRINT_TO_PDF_OUT)',
    '  --no-adblock          Werbung nicht herausfiltern (Seite wie geliefert)',
    '  --tlp <Stufe>         TLP-Kennzeichen: clear, green, amber, amber+strict, red',
    '                        (Standard: clear)',
    '  --topic <Schema:Code> Thema (mehrfach möglich), z. B. gitoc-oci:human-trafficking,',
    '                        ptp-topic:drones, mitre-attack:T1566, disarm:T0085,',
    '                        x-eigene-liste:code',
    '  --tag <Wort>          freies Schlagwort (mehrfach möglich)',
    '  --rating <Wert>       eigene Bewertung nach Admiralty Code, z. B. B2',
    '                        (Standard: F6 = nicht bewertet)',
    '  --pdfa-check <Weg>    PDF/A mit veraPDF prüfen: auto, local, docker, podman, off',
    '                        (Standard: auto = was installiert ist)',
    '  --time-server <Wahl>  Zeitquelle für die Abrufzeit: de (PTB, Standard),',
    '                        at, se, nl oder Name eines NTS-Servers',
    '  --no-time-sync        keine Zeitquelle fragen, nur die Rechneruhr nutzen',
    '  --no-timestamp        keinen Zeitstempel (RFC 3161) für manifest.json holen',
    '  --tsa <Adresse>       eigene Zeitstempelstelle (Standard: DigiCert, dann Sectigo)',
    '  --timestamp-all       Zeitstempel von allen Stellen holen, nicht nur von der ersten',
    '                        (mit --tsa: eigene Stelle plus DigiCert und Sectigo;',
    '                        abschalten mit --no-timestamp-all)',
    '  --tsa-qualified       die eigene Stelle ist qualifiziert (eIDAS)',
    '  --tsa-auth <Art>      Anmeldung bei der eigenen Stelle: basic, bearer oder p12',
    '                        (nur mit https://)',
    '  --tsa-secret <Ort>    wo Passwort, Token oder P12-Passwort liegt:',
    '                        keychain:<Name> (macOS-Schlüsselbund),',
    '                        wincred:<Name> (Windows-Anmeldeinformationen),',
    '                        secret-service:<Name> (Linux) oder env:<VARIABLE>',
    '  --tsa-user <Name>     Benutzername für basic (beim Schlüsselbund: aus dem Eintrag)',
    '  --tsa-cert <Datei>    Zertifikatsdatei (.p12) für p12',
    '  --no-trusted-list     eigene Stelle nicht mit der EU-Vertrauensliste prüfen',
    '  --collector <Pseudonym> erfassende Person (nur Pseudonym; auch PRINT_TO_PDF_COLLECTOR)',
    '  --role <Rolle>          Rolle dabei: investigator, examiner, custodian oder recipient (in Verwahrkette und Akte)',
    '  --device-passphrase <Verweis>  Passwort des Geräteschlüssels (keychain:<Name> oder env:<VARIABLE>; auch PRINT_TO_PDF_DEVICE_PASSPHRASE); jede neue Zeile wird damit signiert',
    '  --no-device             ausdrücklich ohne Gerätesignatur schreiben (wenn ein Geräteschlüssel da ist)',
    '  --persona <Text>      genutzte virtuelle Identität, z. B. "Recherche-Konto"',
    '  --private-record      versiegelte interne Aufzeichnung neben dem Ordner',
    '                        (Rechner, Benutzer, Netz; im Manifest nur ein Hash)',
    '  --collector-name, --collector-ip  Klarname und eigene IP, nur mit --private-record',
    '  --no-network-evidence keine Netzbelege (Server-IP, Weiterleitungen, Header,',
    '                        TLS-Zertifikate, DNS-Abfrage)',
    '  --no-tdm-check        tdmrep.json und robots.txt des Servers nicht abrufen',
    '                        (Vorbehalt für Text und Data Mining; Header und Meta',
    '                        werden trotzdem gelesen)',
    '  --proxy socks5://HOST:PORT  alle Abrufe über diesen SOCKS5-Proxy, z. B. Tor',
    '                        (127.0.0.1:9050, Tor Browser: 9150). Die Namen löst der',
    '                        Proxy auf. Ohne Proxy keine Erfassung. Auch über',
    '                        PRINT_TO_PDF_PROXY. Zeitabgleich ist dann aus.',
    '  --direct-time-sync    mit --proxy: Zeitserver trotzdem direkt fragen (der',
    '                        Zeitserver sieht dann Ihre IP, aber nicht die Seite)',
    '  --no-article          keine Textfassung (Markdown), keine Seitendaten',
    '  --no-mhtml            keine MHTML-Datei',
    '  --no-screenshot       kein Bildschirmfoto der ganzen Seite',
    '  --no-wacz             kein Web-Archiv (WACZ)',
    '  --wacz-key <Verweis>  WACZ signieren; Schlüssel aus keychain:, secret-service:,',
    '                        wincred: oder env: (anlegen mit: print-to-pdf wacz-key)',
    '  --bundle <Form>       folder (Standard) oder zip: jeden Beleg als eine ZIP-Datei',
    '  --json                für Programme: je Ereignis eine JSON-Zeile auf der',
    '                        Standardausgabe; Meldungen gehen auf die Fehlerausgabe',
    '  --chrome <Pfad>       Pfad zu Chrome (Standard: installiertes Google Chrome)',
    '  --help                Diese Hilfe',
    '  --version             Version anzeigen',
    '',
    'Hinweis: Ohne Anmeldung und Cookies. Cookie-Banner oder Bezahlschranken',
    'können im PDF erscheinen. Dafür die Chrome-Erweiterung nutzen.',
  ].join('\n'),
  noInput: 'Bitte eine Linkliste angeben. Hilfe: print-to-pdf --help',
  cannotRead: (file, reason) => `Die Datei „${file}“ kann nicht gelesen werden: ${reason}`,
  noUrls: 'Die Liste enthält keine gültige Adresse (http oder https).',
  cannotCreateFolder: (folder, reason) => `Der Ordner „${folder}“ kann nicht angelegt werden: ${reason}`,
  skippedLine: (line, text) => `Zeile ${line} übersprungen (keine http- oder https-Adresse): ${text}`,
  badTimeout: 'Das Zeitlimit muss eine Zahl von Sekunden zwischen 5 und 600 sein.',
  chromeMissing: (reason) => `Chrome konnte nicht gestartet werden: ${reason}\nTipp: Pfad mit --chrome angeben.`,
  saving: (i, n, url) => `[${i}/${n}] ${url}`,
  saved: (file) => `      gespeichert: ${file}`,
  failed: (reason) => `      FEHLER: ${reason}`,
  summary: (ok, failed, folder) => `Fertig: ${ok} gespeichert, ${failed} fehlgeschlagen. Ordner: ${folder}`,
  failedHeading: 'Fehlgeschlagen:',
  timedOut: (s) => `Zeitlimit von ${s} Sekunden überschritten`,
  httpError: (status) => `Der Server antwortete mit Status ${status}`,
  filtersLoading: 'Werbefilter: Listen werden geladen (höchstens einmal pro Woche) …',
  filtersReady: (at) => `Werbefilter: an (Listen vom ${at})`,
  filtersStale: (at) => `Werbefilter: an, aber Listen veraltet (vom ${at}); Aktualisierung fehlgeschlagen`,
  filtersUnavailable: (reason) => `Werbefilter: nicht verfügbar (${reason}). Es wird ohne Filter gespeichert.`,
  filtersOff: 'Werbefilter: aus',
  blockedCount: (n) => `      Werbung/Tracker blockiert: ${n}`,
  badTlp: 'Unbekanntes TLP-Kennzeichen. Erlaubt: clear, green, amber, amber+strict, red.',
  badRating: 'Unbekannte Bewertung. Erlaubt: Buchstabe A–F und Zahl 1–6, z. B. B2.',
  indexRebuilt: (n, folder) => `index.jsonl neu aufgebaut: ${n} Belege in ${folder}`,
  incompleteFolder: (name) => `Unvollständig (keine manifest.json oder JSON-Datei): ${name}`,
  badCheck: 'Unbekannter Wert für --pdfa-check. Erlaubt: auto, local, docker, podman, off.',
  checkReady: (label) => `PDF/A-Prüfung: an (${label})`,
  checkMissing:
    'PDF/A-Prüfung: nicht verfügbar. Die Dateien werden als PDF/A-2u geschrieben, aber nicht geprüft. ' +
    'Anleitung zur Prüfung: siehe docs/anleitung.md, Abschnitt PDF/A.',
  checkOff: 'PDF/A-Prüfung: aus',
  checkResult: (pdf, pdfa3) => `      PDF/A geprüft: ${pdf}, Zusatzkopie ${pdfa3}`,
  checkAborted: '      Hinweis: Die PDF/A-Prüfung wurde abgebrochen (zum Beispiel zu wenig Speicher). Die Datei ist gespeichert und als „nicht geprüft“ vermerkt.',
  checkFailed: '      Achtung: Die PDF/A-Prüfung ist fehlgeschlagen. Die Datei ist gespeichert, aber nicht als PDF/A bestätigt.',
  badTimeServer: 'Unbekannte Zeitquelle. Erlaubt: de, at, se, nl oder ein Servername wie ptbtime1.ptb.de.',
  badTsa: 'Die Adresse der Zeitstempelstelle muss mit http:// oder https:// beginnen.',
  badTsaAuth:
    'Anmeldung bei der Zeitstempelstelle: --tsa-auth braucht --tsa mit https:// und --tsa-secret ' +
    '(keychain:<Name>, wincred:<Name>, secret-service:<Name> oder env:<VARIABLE>). basic braucht --tsa-user ' +
    '(außer bei keychain und wincred), p12 braucht --tsa-cert. Das Passwort selbst nie auf die Kommandozeile schreiben.',
  secretRead: (ref) => `Anmeldung für die Zeitstempelstelle gelesen aus ${ref}`,
  stampQualified: (level, detail) =>
    ({
      'verified-by-trusted-list': `      Qualifiziert: bestätigt durch die EU-Vertrauensliste (${detail})`,
      'stated-by-authority': `      Qualifiziert: nur laut Zeitstempelstelle, nicht durch die EU-Vertrauensliste bestätigt${detail === '' ? '' : ` (${detail})`}`,
      'stated-by-user': `      Qualifiziert: nur laut deiner Angabe (--tsa-qualified), nicht bestätigt${detail === '' ? '' : ` (${detail})`}`,
      no: `      Nicht qualifiziert${detail === '' ? '' : ` (${detail})`}`,
    })[level],
  trustedListOff: 'EU-Vertrauensliste: aus (die eigene Zeitstempelstelle wird nicht geprüft)',
  referencesHeader: 'Eingebaute Referenzdaten (Stand · zuletzt geprüft):',
  referenceLine: (name, asOf, checkedAt) => `  ${name}: ${asOf ?? '–'} · ${checkedAt}`,
  referencesOverdue: (names) =>
    `Achtung: Diese eingebauten Referenzdaten wurden lange nicht geprüft: ${names.join('; ')}. Bitte print-to-pdf aktualisieren (neue Version).`,
  networkSaved: (n) => {
    const last = n.hops[n.hops.length - 1];
    const parts = [
      n.via === undefined ? `Server ${last?.remoteAddress ?? 'unbekannt'}` : 'über Proxy (Server-IP nicht bekannt)',
      n.hops.length > 1 ? `${n.hops.length - 1} Weiterleitung(en)` : 'keine Weiterleitung',
      n.tls === undefined ? 'ohne TLS' : `${n.tls.protocol}, ${n.tls.certificates.length} Zertifikat(e)`,
      n.dns === undefined ? (n.via === undefined ? 'ohne DNS' : 'keine eigene DNS-Abfrage') : n.dns.serverAddressListed === false ? 'DNS nennt eine andere Adresse' : 'DNS passt',
    ];
    return `      Netzbelege: ${parts.join(', ')}${n.redactions > 0 ? ` (${n.redactions} Werte geschwärzt)` : ''}`;
  },
  tdmInfo: (t) => {
    const where = [...new Set(t.findings.map((f) => f.source))].join(', ');
    return {
      reserved: `      Text und Data Mining: VORBEHALTEN (${where}). Rechte prüfen, bevor die Inhalte automatisch ausgewertet werden.`,
      'not-reserved': `      Text und Data Mining: ausdrücklich nicht vorbehalten (${where}).`,
      'none-found': '      Text und Data Mining: kein maschinenlesbarer Vorbehalt gefunden. Das heißt nicht, dass es erlaubt ist.',
      unknown: '      Text und Data Mining: nicht geprüft.',
    }[t.status];
  },
  secretProblem: (reason, ref) =>
    ({
      'not-found': `Keine Anmeldedaten gefunden unter ${ref}. Bitte den Eintrag anlegen oder den Namen prüfen.`,
      unsupported: `${ref} gibt es auf diesem System nicht. Bitte env:<VARIABLE> nutzen.`,
      failed: `Die Anmeldedaten unter ${ref} konnten nicht gelesen werden oder sind ungültig.`,
      'bad-user': `Für basic fehlt ein gültiger Benutzername (--tsa-user oder Konto im Schlüsselbund-Eintrag ${ref}); ein Doppelpunkt ist nicht erlaubt.`,
      'bad-cert': `Die Zertifikatsdatei ${ref} ließ sich nicht öffnen: Datei fehlt, ist zu groß oder das Passwort passt nicht.`,
    })[reason],
  clockSynced: (method, server, ms) =>
    `Zeit: ${server} (${method === 'nts' ? 'NTS, geschützt' : 'NTP, ungeschützt'}), Rechneruhr weicht ${seconds(ms, true)} ab`,
  clockSystem: (reason) => `Zeit: keine Zeitquelle erreicht, es gilt die Rechneruhr (${reason})`,
  clockOff: 'Zeit: nur Rechneruhr (--no-time-sync)',
  stampOk: (authority, time) => `      Zeitstempel: ${authority}, ${time}`,
  stampFailed: (reasons) => `      Achtung: kein Zeitstempel erhalten (${reasons}). Der Beleg ist trotzdem gespeichert.`,
  stampOff: 'Zeitstempel: aus',
  chromeSandbox:
    'Chrome/Chromium konnte seine Sandbox nicht starten. Das passiert oft in Docker-Containern, weil deren Schutzprofil die nötigen ' +
    'Linux-Funktionen sperrt. Lösung: Container mit einem passenden seccomp-Profil starten (siehe Anleitung). Die Sandbox wird nicht abgeschaltet.',
  pageChanged: 'Die Seite hat während des Speicherns ihre Adresse gewechselt. Nicht gespeichert, damit Adresse und Inhalt sicher zusammenpassen.',
  stampGap: (n) => `      Achtung: Zeitstempel und Abrufzeit liegen ${n} Minuten auseinander. Eine Uhr stimmt nicht – bitte prüfen.`,
  articleOff: 'Textfassung: aus',
  articleUnavailable: (reason) => `Textfassung: nicht verfügbar (${reason}). Es wird ohne Textfassung gespeichert.`,
  articleSaved: (n) => `      Textfassung (Markdown) gespeichert, ${n} Kennungen gefunden`,
  extrasSaved: (roles, bytes) => `      Zusätzlich gespeichert: ${extraList(roles, 'de')} (${megabytes(bytes, true)})`,
  captureNote: (note) =>
    note.kind === 'address-redacted'
      ? '      Hinweis: Die Seitenadresse enthielt Ihre IP-Adresse. Sie wurde im Beleg geschwärzt (REDACTED-IP).'
      : note.kind === 'bot-check'
      ? '      ACHTUNG: Die Seite zeigt eine Bot-Abwehr (z. B. CAPTCHA oder „Einen Moment …“) statt des Inhalts. Der Beleg zeigt nur diese Abwehrseite. Bitte mit der Browser-Erweiterung speichern.'
      : note.kind === 'screenshot-cut'
      ? `      Hinweis: Bildschirmfoto nach ${note.heightPx} Pixeln abgeschnitten (sehr lange Seite)`
      : `      Hinweis: ${note.kind === 'mhtml-failed' ? 'MHTML' : 'Bildschirmfoto'} nicht möglich (${note.detail})`,
  waczEmpty: '      Hinweis: Web-Archiv leer, es wurde nichts mitgeschnitten',
  badBundle: 'Unbekannter Wert für --bundle. Erlaubt: folder, zip.',
  badTopic:
    'Unbekanntes Thema. Form: Schema:Code. Schemata: gitoc-oci (Kriminalitätsmärkte des Global Organized Crime Index), ' +
    'ptp-topic (z. B. drones, hybrid-warfare, fraud, disinformation, ransomware), mitre-attack (z. B. T1566), disarm (z. B. T0085) ' +
    'oder eine eigene Liste x-<name>:<code>. Alle Codes: Anleitung, Abschnitt „Themen und Schlagworte“.',
  badTag: 'Ein Schlagwort hat 1 bis 64 Zeichen: Buchstaben, Ziffern, Leerzeichen und . _ -',
  badCollector:
    'Angaben zur erfassenden Person: --collector und --persona höchstens 100 Zeichen ohne Steuerzeichen. --role nur mit einer dieser Rollen: investigator, examiner, custodian, recipient. --collector-name und --collector-ip (gültige IP) nur zusammen mit --private-record.',
  syncedFolder: (service, where, refused) =>
    refused
      ? `Der Zielordner wird von ${service} abgeglichen (${where}). Belege würden auf fremde Server kopiert. Diese Schutzstufe speichert dort nicht. Bitte einen anderen Ordner wählen, oder bewusst --allow-synced-folder angeben.`
      : `Hinweis: Der Zielordner wird von ${service} abgeglichen (${where}). Alle Belege werden damit auch auf dessen Server kopiert.`,
  spotlightAdvice: 'Hinweis: Spotlight nimmt die Belege in seinen Suchindex auf. Ein Zielordner, dessen Name auf „.noindex“ endet (z. B. Belege.noindex), wird nicht erfasst.',
  caseDestroyed: (dir, count) =>
    `Akte ${dir} gelöscht: ${count} Schlüsseldatei(en) überschrieben und entfernt. Niemand kann die Daten mehr öffnen – auch nicht mit Passphrase, Teilschlüsseln oder persönlichen Schlüsseln. Achtung: Kopien der Akte oder Sicherungen (z. B. Time Machine) enthalten die Schlüssel weiter; bitte auch dort löschen. Das Siegel bleibt und belegt das Löschen.`,
  sealDestroyed: (at, stamped, members) =>
    `OK      Akte durch Vernichten der Schlüssel gelöscht am ${at}${stamped === undefined ? '' : ` (Zeitstempel ${stamped})`}. Siegel unversehrt; ${members} Beleg(e) waren enthalten und sind nicht mehr lesbar.`,
  destroyStamped: (time) => `      Löschung mit Zeitstempel vom ${time}`,
  destroyStampFailed: '      Löschung vermerkt und signiert, aber ohne Zeitstempel (keiner erhalten).',
  destroyUnfinished: 'Das Löschen wurde nicht beendet (oder Schlüssel sind zurückgekehrt, z. B. aus einer Sicherung). „case destroy“ mit derselben Bestätigung beendet es.',
  caseResealed: (dir, count) =>
    count === 0 ? `Akte ${dir}: Alle Dateien lassen sich schon mit dem Akten-Schlüssel öffnen; nichts zu tun.` : `Akte ${dir}: ${count} Datei(en) zusätzlich mit dem Akten-Schlüssel umschlagen. Der Akten-Schlüssel öffnet jetzt alles rein symmetrisch.`,
  caseRekeyed: (from, to, members, mayDelete) => `Akte neu verschlüsselt nach ${to} (${members} Beleg(e)). ${mayDelete ? `Die alte Akte in ${from} bleibt unverändert; löschen Sie sie, wenn die neue geprüft ist.` : `Behalten Sie die alte Akte in ${from}.`}`,
  plainShareWritten: (file) => `Teilschlüssel (Klartext, nur für Sie lesbar) in ${file}. Bitte außerhalb jedes Rechners weitergeben (Papier, Stick) und die Datei danach löschen.`,
  caseKeyFilesWritten: (file, pub, kind) =>
    [`Neuer Schlüssel (${kind}) gespeichert in ${file} (nur für Sie lesbar).`, 'Bitte an einem sicheren Ort aufbewahren (z. B. verschlüsselter Stick) – die Datei ist zu groß für manche Schlüsselbunde.', `Öffentlicher Empfänger zum Weitergeben (für --recipient): ${pub}`].join('\n'),
  keyProblem: (reason, detail) =>
    ({
      'no-mceliece': `Das Programm von libmceliece wurde nicht gefunden (${detail}). Bitte libmceliece installieren und gegebenenfalls PRINT_TO_PDF_MCELIECE_DIR auf seinen bin-Ordner setzen (siehe Anleitung).`,
      'mceliece-failed': `libmceliece meldet einen Fehler: ${detail}`,
      'bad-key': `Dieser Schlüssel oder Empfänger wird nicht angenommen (nur Post-Quanten-age, Classic McEliece 6960119 oder beides): ${detail}`,
      'no-way': `Für ${detail} gibt es keinen Weg zum Öffnen – bitte Empfänger, Passphrase oder Teilschlüssel angeben.`,
    })[reason],
  highRiskNeedsCase: 'Schutzstufe Hochrisiko: Belege werden nur direkt in eine verschlüsselte Akte gespeichert. Bitte eine anlegen (case init <Akte> --recipient …) und mit --case <Akte> speichern.',
  diskEncryption: (state) =>
    state === 'off'
      ? 'Schutzstufe Hochrisiko: Die Festplatte ist nicht verschlüsselt (FileVault aus). Belege liegen beim Erfassen kurz im Klartext, und auf SSDs lässt sich das nicht sicher löschen. Bitte erst FileVault einschalten.'
      : 'Hinweis: Ob die Festplatte verschlüsselt ist, lässt sich auf diesem System nicht prüfen. Bitte selbst sicherstellen (BitLocker, LUKS), denn Belege liegen beim Erfassen kurz im Klartext.',
  workLeft: (folder) => `Im Arbeitsordner der Akte liegen noch Belege, die nicht verschlüsselt werden konnten: ${folder}. Bitte prüfen und danach löschen.`,
  caseFingerprint: (fp) => `Fingerabdruck der Akte: ${fp}\n      Geben Sie ihn auf anderem Weg (Papier, Telefon) an alle Geräte weiter, die in diese Akte erfassen: --case-fingerprint ${fp}`,
  signatureValid: (fp, seq, captures, source) => `OK      Signiert bis Siegelzeile ${seq}${captures > 0 ? `; danach ${captures} Erfassung(en) ohne Schlüssel (mit „case sign“ prüfen und bestätigen)` : ''}. Fingerabdruck ${fp} – ${source === 'given' ? 'stimmt mit dem angegebenen überein.' : source === 'pinned' ? 'stimmt mit dem auf diesem Gerät bestätigten überein.' : source === 'first-contact' ? 'stimmt mit dem beim ersten Kontakt gemerkten überein (nie auf anderem Weg bestätigt).' : 'nicht verglichen: bitte mit dem Fingerabdruck vergleichen, den Sie auf anderem Weg bekommen haben (--case-fingerprint).'}`,
  signatureNone: (before, oldFormat) => oldFormat ? 'Hinweis: Diese Akte ist nicht signiert. Ihr Format (Version 0.18) kennt keine Signatur. Ob jemand die Akte ausgetauscht hat, ist nicht zu erkennen. Vergleichen Sie zuerst den Inhalt mit einer vertrauenswürdigen Kopie. Danach „case rekey“ nutzen: Das bringt die Akte in das neue Format und signiert, was jetzt darin steht.' : before ? 'Hinweis: Diese Akte ist nicht signiert (erstellt vor Version 0.22; eine neuere Akte ist nie unsigniert). Ob jemand die Akte ausgetauscht hat, ist nicht zu erkennen. Vergleichen Sie zuerst den Inhalt mit einer vertrauenswürdigen Kopie, und prüfen Sie die Empfängerliste. Danach „case sign --add-signing-key“ mit dem Akten-Schlüssel nutzen: Das signiert, was jetzt in der Akte steht.' : 'Hinweis: Diese Akte hat keine Signatur. Ob das von Anfang an so war, ist nicht zu erkennen. Bitte den Fingerabdruck prüfen (--case-fingerprint) oder die Akte mit einer vertrauenswürdigen Kopie vergleichen.',
  signatureProblem: (code, detail) => `FEHLER  ${SIGNATURE_DE[code] ?? code}${detail === undefined ? '' : ` (${deSigningTrace(detail)})`}`,
  caseReplacedAt: 'In diesem Ordner hat dieses Gerät bisher eine andere Akte gesehen (z. B. ein anderer Stick am selben Ort, oder die Akte wurde ausgetauscht). Bitte den Fingerabdruck angeben, den Sie auf anderem Weg bekommen haben: --case-fingerprint …',
  replacePinNeedsFingerprint: '--replace-pin braucht den neuen Fingerabdruck, den Sie auf anderem Weg bekommen haben: --case-fingerprint …',
  signedRecipients: (names) => `      Die Signatur deckt diese Empfänger ab – bitte prüfen, ob es Ihre sind: ${names}`,
  pinFileDamaged: (file) => `Achtung: Die Datei mit den gemerkten Fingerabdrücken ist beschädigt oder gesperrt: ${file}. Bitte prüfen; bis dahin wird nichts in verschlüsselte Akten erfasst.`,
  confirmedCapture: (id, at, stamped) => `        bestätigt: Beleg ${id}, erfasst ${at}${stamped ? ', mit Zeitstempel' : ' – OHNE Zeitstempel'}`,
  lockLeft: (file) => `Hinweis: Diese Sperrdatei ließ sich nicht löschen: ${file}. Am Ergebnis dieses Laufs ändert das nichts. Solange sie da ist, kann das Werkzeug melden, dass ein anderer Lauf arbeitet. Meist räumt ein späterer Lauf sie weg. Sonst löschen Sie die Datei selbst, wenn kein anderer Lauf mehr arbeitet.`,
  caseNotRemembered: (kind) => kind === 'rolled-back' ? 'FEHLER  Die Akte setzt den Stand nicht fort, den dieses Gerät zuletzt gesehen hat: Sie wurde zurückgedreht oder ausgetauscht. Vielleicht wurde eine ältere Fassung zurückgelegt. Oder es ist die alte Akte, die nach „case migrate“ liegen geblieben ist: Dann bitte die neue Akte verwenden.' : 'FEHLER  Dieses Gerät hat für diese Akte einen anderen Fingerabdruck gemerkt. Bitte den Fingerabdruck auf einem anderen Weg mit dem Schlüsselinhaber vergleichen.',
  caseKeyMissing: 'ACHTUNG Dieses Gerät kennt die Akte als signiert, aber sie hat keinen Signaturschlüssel. Entweder hat jemand den Schlüssel entfernt, oder es ist eine Arbeitskopie aus „case open“. Bei einer Arbeitskopie zählt die verschlüsselte Akte.',
  casePinsUnreadable: (file) => `ACHTUNG Die Datei mit den gemerkten Ständen ist beschädigt oder nicht lesbar: ${file}. Ob die Akte zurückgedreht wurde, ist deshalb nicht geprüft.`,
  encryptPinNotStored: (file, why) => `ACHTUNG Die verschlüsselte Akte ist fertig, aber dieses Gerät konnte sich den Stand der unverschlüsselten Akte nicht merken (${file}: ${why}). Es erkennt darum vielleicht nicht, wenn jemand eine ältere Fassung von ihr zurücklegt.`,
  casePinNotStored: (file, why) => `ACHTUNG Die Zeile steht signiert in der Akte, aber dieses Gerät konnte den neuen Stand nicht merken (${file}: ${why}). Es erkennt darum nicht, wenn jemand eine Fassung von vor dieser Zeile zurücklegt. Bitte die Ursache beheben und „case sign“ ausführen.`,
  caseStateToCompare: (seq, at, registered, revoked) => `HINWEIS Dieses Gerät hat noch keinen Stand dieser Akte gemerkt und kann eine ältere Fassung nicht erkennen. Bitte vergleichen: letzte Zeile ist Ereignis ${seq} vom ${at}; eingetragene Geräte: ${registered.length === 0 ? 'keine' : registered.join(', ')}; gesperrte Geräte: ${revoked.length === 0 ? 'keine' : revoked.join(', ')}.`,
  pinNotStored: (file, why) => `Hinweis: Der Beleg ist in der Akte, aber dieses Gerät konnte seinen letzten Stand nicht speichern (${file}: ${why}). Die Prüfung auf Zurückdrehen beginnt beim früheren Stand.`,
  pendingFinished: (o, signed) => o === 'finished' ? `Hinweis: Ein abgebrochener Schritt (z. B. reseal) ${signed ? 'war signiert und ' : ''}wurde jetzt zu Ende geführt.` : 'Hinweis: Ein Journal eines abgebrochenen Schritts passte nicht zur Akte und wurde verworfen; an der Akte wurde nichts geändert.',
  stepReplaced: (files) => `Beim Beenden ersetzt: ${files.join(', ')}. Diese Datei fehlte oder war anders als im Siegel. Können Sie das nicht erklären, nehmen Sie es ernst.`,
  stepUnconfirmed: 'Der Fingerabdruck aus `case check` ist noch nicht bestätigt. Starten Sie `case sign` mit Ihrer Passphrase oder Ihren Teilen und notieren Sie erst den Fingerabdruck, den dieser Befehl zeigt.',
  stepWaiting: ({ wait, kind, staged, unreadable }, caseState) => {
    const whole = caseState === 'whole';
    const keyFirst = 'Die Akte ist heil. Beenden Sie aber zuerst diesen Schritt, bevor Sie etwas erfassen oder `case reseal` oder `case destroy` starten. Sonst meldet die Akte einen entfernten Signaturschlüssel und nimmt nichts mehr an, bis jemand mit Passphrase oder Teilen `case sign --add-signing-key` wiederholt. Nach `case destroy` geht das nicht mehr.';
    if (whole && wait.why === 'locked') return `Ein anderer Lauf arbeitet gerade an der Akte. ${kind === 'signing-key' ? keyFirst : 'Die Akte ist heil.'}`;
    if (wait.why === 'not-json') return 'Das Journal `seal.pending.json` ist kein lesbares JSON. In einem abgeglichenen Ordner warten Sie, bis der Abgleich fertig ist. Starten Sie dann `case check`. Bitte verschieben Sie die Datei nicht.';
    if (wait.why === 'not-a-file') return `Unter dem Namen \`seal.pending.json\` liegt keine Datei, sondern ein Ordner, ein Link oder etwas anderes.${whole ? ' Bitte verschieben Sie genau diesen Eintrag aus der Akte und starten Sie dann `case check`.' : ' Bitte lassen Sie ihn liegen und klären Sie zuerst, warum die Akte nicht unversehrt ist.'}`;
    const state = !whole
      ? ` Bis dahin nimmt die Akte nichts Neues an.${caseState === 'keyGone' && kind === 'signing-key' ? ' Vermutlich kam nach dem abgebrochenen Nachrüsten eine Erfassung oder ein anderer Schritt dazu. Dann wiederholt jemand mit Passphrase oder Teilen `case sign --add-signing-key`. Lehnt der Befehl ab, nehmen Sie die Meldung ernst.' : ''}`
      : kind === 'resealed'
        ? ' Es sperrt nichts.'
        : kind === 'signing-key'
          ? ` ${keyFirst}`
          : '';
    const again = whole && wait.why === 'files' && kind !== undefined ? ` Kommt die Datei nicht mehr, wiederholen Sie \`${kind === 'resealed' ? 'case reseal' : 'case sign --add-signing-key'}\`.` : '';
    return `Das Journal \`seal.pending.json\` gehört zu einem Schritt, der sich gerade nicht beenden lässt (Grund: ${stepWhyDe(wait)}).${state}${again}${unreadable === true ? ' Bitte löschen Sie nichts.' : ''}${staged.length === 0 ? '' : ` Diese Dateien nennt es, bitte nicht löschen: ${staged.join(', ')}.`} Prüfen Sie Platz und Rechte; ein nur lesbares Laufwerk kopieren Sie zuerst. In einem abgeglichenen Ordner warten Sie, bis der Abgleich fertig ist. Starten Sie dann \`case check\`. Legen Sie bis dahin keine Sicherung zurück. Meldet \`case check\` danach noch eine Veränderung, nehmen Sie sie ernst.`;
  },
  checkPreliminary: 'Ein anderer Lauf arbeitet gerade an der Akte. Dieses Ergebnis ist vorläufig; bitte prüfen Sie später noch einmal. Eine liegen gebliebene Sperre läuft nach spätestens 15 Minuten ab.',
  destroyUnsigned: (why) => `Achtung: Notlöschung ohne Signatur (${SIGNATURE_DE[why] ?? why}). Später lässt sich nicht von einer gefälschten Löschung unterscheiden, dass Sie gelöscht haben.`,
  openReplacedWarning: 'Achtung: Dieses Gerät hat in diesem Ordner eine andere Akte oder einen späteren Stand gesehen. Die Akte wurde trotzdem geöffnet und vollständig geprüft – bitte mit dem Fingerabdruck und Ihrem letzten Stand vergleichen.',
  rekeyNewFingerprint: '      Die neue Akte hat einen neuen Fingerabdruck. Geräte, die die alte Akte kennen, brauchen ihn: --case-fingerprint <neu> --replace-pin.',
  openSignatureWarning: (code) => `Achtung: ${SIGNATURE_DE[code] ?? code} Die Inhalte wurden vollständig geprüft; der öffentliche Teil könnte aber verändert worden sein. Bitte mit --case-fingerprint vergleichen.`,
  caseSigned: (fp, newKey, confirmed) => `Akte signiert${newKey ? ' (neuer Signaturschlüssel)' : ''}${confirmed > 0 ? `; ${confirmed} Erfassung(en) ohne Schlüssel geöffnet, geprüft und bestätigt (Liste unten)` : ''}.\n      Fingerabdruck: ${fp}${newKey ? '\n      Geben Sie ihn auf anderem Weg an alle Geräte weiter, die in diese Akte erfassen.' : ''}`,
  fingerprintConflict: 'Der angegebene Fingerabdruck passt nicht zu dem, den dieses Gerät für die Akte gespeichert hat. Nichts wurde erfasst. Bitte klären, welcher stimmt.',
  caseRolledBack: 'Die Akte setzt den Stand nicht fort, den dieses Gerät zuletzt gesehen hat: Sie wurde zurückgedreht oder ausgetauscht. Nichts wurde erfasst.',
  caseUnsignedRefused: 'Die Stufe high-risk erfasst nur in signierte Akten. Bitte die Akte zuerst mit einem Schlüssel signieren („case sign“) und den Fingerabdruck mitgeben.',
  caseUnsigned: 'Hinweis: Diese Akte ist nicht signiert. Wer Schreibzugriff hat, könnte Erfassungen auf eigene Schlüssel umlenken. Bitte mit einem Schlüssel „case sign“ ausführen.',
  caseNeedsFingerprint: 'Die Stufe high-risk erfasst nur, wenn der Fingerabdruck der Akte auf diesem Gerät bestätigt ist. Bitte den Fingerabdruck angeben, den Sie von der Person bekommen haben, die die Akte angelegt hat (nicht aus einer Ausgabe dieses Werkzeugs kopieren): --case-fingerprint … Nichts wurde erfasst.',
  casePinnedFirst: (fp) => `Erstes Erfassen in diese Akte auf diesem Gerät: Fingerabdruck ${fp} gemerkt, aber NICHT verglichen. Bitte mit dem vergleichen, den Sie auf anderem Weg bekommen haben, und dann --case-fingerprint angeben.`,
  casePinned: (fp) => `Fingerabdruck bestätigt (${fp}); auf diesem Gerät gemerkt.`,
  caseMismatch: CASE_MISMATCH.de,
  sharesTogether: (k) => `Achtung: In einem Ordner liegen ${k} oder mehr Teilschlüssel – zusammen öffnen sie die Akte. Bitte sofort verteilen (z. B. je einer auf einen eigenen Stick) und hier löschen. Gelöschte Dateien können in Sicherungen und Schnappschüssen bleiben.`,
  caseRecipientPq: 'Hinweis: Die Programme für Classic McEliece fehlen. Belege, die ohne Schlüssel in diese Akte erfasst werden, sind darum bis zu „case reseal“ nur mit dem gitterbasierten Verfahren (ML-KEM) geschützt.',
  plainLeftovers: (folders) => `Achtung: Von einem früheren, abgebrochenen Lauf liegen noch unverschlüsselte Arbeitsordner: ${folders}. Bitte prüfen und löschen.`,
  unlistedFiles: (names) => `Hinweis: Diese Dateien deckt das Siegel nicht ab; sie werden beim Öffnen nicht beachtet (Rest eines abgebrochenen Laufs oder von außen hinzugefügt): ${names}`,
  caseEncrypted: (target, members, files, shares) =>
    `Verschlüsselte Akte in ${target}: ${members} Beleg(e), ${files} verschlüsselte Datei(en)${shares === undefined ? '' : `, Teilschlüssel ${shares}`}. Die Akte im Klartext bleibt unverändert; löschen Sie sie selbst, wenn sie nicht mehr gebraucht wird.`,
  caseOpenedPlain: (target, members) => `Akte geöffnet nach ${target}: ${members} Beleg(e), vollständig und unverändert. Dieser Ordner ist Klartext – bitte nur in einem geschützten Bereich nutzen.`,
  sealOk: (members, events, root, stamped) => `OK      Verschlüsselte Akte vollständig und unverändert (ohne Schlüssel geprüft): ${members} Beleg(e), ${events} Ereignis(se), ${stamped} mit Zeitstempel. Wurzel ${root}`,
  caseKeyWritten: (file, recipient) =>
    [`Neuer Schlüssel (Post-Quanten) gespeichert in ${file} (nur für Sie lesbar).`, 'Bitte in den Schlüsselbund oder einen Passwort-Speicher übernehmen und die Datei danach löschen.', `Empfänger zum Weitergeben (für --recipient):`, recipient].join('\n'),
  cryptProblem: (reason, detail) =>
    ({
      'bad-recipient': `Dieser Empfänger wird nicht angenommen (nur Post-Quanten-Schlüssel age1pq1… oder age1tagpq1…): ${detail}…`,
      'weak-passphrase': `Die Passphrase ist zu kurz (mindestens ${detail} Zeichen, z. B. sechs zufällige Wörter).`,
      'no-key': `Es fehlt ein Schlüssel – oder in Variante B sind persönliche Schlüssel nicht erlaubt: ${detail}`,
      'wrong-key': `Mit diesem Schlüssel lässt sich die Akte nicht öffnen: ${detail}`,
      'bad-share': `Die Teilschlüssel passen nicht (zu wenige, doppelt, von einer anderen Akte oder verändert): ${detail}`,
      'not-encrypted': `Das ist keine verschlüsselte Akte: ${detail}`,
      exists: `Der Zielordner ist nicht leer: ${detail}`,
      broken: `Die Akte ist nicht unversehrt: ${detail}`,
      'age-program': `Das Programm age (mit Plugin) konnte nicht entschlüsseln: ${detail}`,
      destroyed: `Diese Akte wurde am ${detail} durch Vernichten der Schlüssel gelöscht. Sie lässt sich nicht mehr öffnen oder ändern.`,
      'not-confirmed': `Das Löschen ist endgültig. Bitte zur Bestätigung die Kennung der Akte angeben: --confirm ${detail}`,
      'old-format': `Das geht nur mit Akten im neuen Format. Bitte vorher „case rekey“ nutzen: ${detail}`,
      'needs-shares': `Diese Akte hat Teilschlüssel. Zum Löschen braucht es ${detail} davon (--share).`,
      'not-anchored': detail.startsWith(NO_SIGNING_KEY) ? 'Diese Akte hat keinen Signaturschlüssel. Vergleichen Sie zuerst ihren Inhalt mit einer vertrauenswürdigen Kopie. Danach nachrüsten mit „case sign --add-signing-key“ und dem Akten-Schlüssel: Das signiert, was jetzt in der Akte steht.' : `Dem Signaturschlüssel der Akte kann nicht vertraut werden (${detail}). Bitte den Fingerabdruck angeben, den Sie auf anderem Weg bekommen haben: --case-fingerprint …`,
      'register-unconfirmed': `Die Akte hat keinen Signaturschlüssel, aber Zeilen im Geräte-Register (Ereignis ${detail}), die keine Signatur der Akte bestätigt. Jeder mit Schreibzugriff könnte sie eingefügt haben. Nichts wurde verschlüsselt. Bitte mit einer vertrauenswürdigen Kopie vergleichen. Stammt die Akte aus einer verschlüsselten Akte, diese mit „case rekey“ neu verschlüsseln.`,
      'register-working-copy': `Das ist eine geöffnete Arbeitskopie mit Zeilen im Geräte-Register (Ereignis ${detail}). Nur die verschlüsselte Akte, aus der sie stammt, kann diese Zeilen bestätigen. Nichts wurde verschlüsselt. Die verschlüsselte Akte mit „case rekey“ neu verschlüsseln; Änderungen in der Arbeitskopie gehen dabei nicht mit.`,
      'register-not-anchored': `Die Akte ist signiert und hat ein Geräte-Register, aber dieses Gerät kennt ihren Fingerabdruck nicht als geprüft: ${detail}. Der Schlüssel könnte von jemand anderem stammen. Nichts wurde verschlüsselt. Bitte den Fingerabdruck auf sicherem Weg vergleichen (z. B. am Telefon) und dann angeben: --case-fingerprint …`,
      'temp-folder': `Der Ordner für temporäre Dateien ist voll oder lässt sich nicht beschreiben: ${detail}. Nichts wurde verschlüsselt. Bitte dort Platz schaffen (bis zur doppelten Größe der Akte) oder mit der Variable TMPDIR (Windows: TEMP) einen anderen privaten Ordner wählen.`,
      'shares-inside': `Teilschlüssel dürfen nicht in der Akte liegen, sonst geben Sie sie mit der Akte weiter: ${detail}. Es wurde nichts angelegt. Bitte bei --shares-out einen Ordner außerhalb der Akte wählen. Liegt er schon außerhalb, legen Sie ihn vorher selbst an und starten Sie neu.`,
      'shares-folder': `Der Ordner für Teilschlüssel ist nicht nutzbar: ${detail}. Entweder ist es kein Ordner, oder es lässt sich nicht feststellen, wo er wirklich liegt. Bitte bei --shares-out einen anderen Ordner angeben, mit seinem gewöhnlichen Pfad.`,
      'target-inside': `Die neue Akte darf nicht in der bisherigen liegen: ${detail}. Wer die bisherige später löscht oder vernichtet, würde die neue mit verlieren. Es wurde nichts angelegt. Bitte einen Ordner außerhalb wählen, mit seinem gewöhnlichen Pfad.`,
      'original-changed': `Während des Umschlüsselns hat sich im Original etwas geändert: ${detail}. Es wurde keine neue Akte angelegt. Bitte ansehen und dann erneut starten, damit nichts fehlt.`,
      'changed-meanwhile': 'Die Akte wurde während des Prüfens geändert. Nichts wurde verschlüsselt. Bitte erneut versuchen.',
      'device-findings': `Die Akte hat Gerätebefunde und wird darum nicht verschlüsselt (in der verschlüsselten Akte wären sie nur mit Schlüssel zu sehen): ${deDeviceFinding(detail)}. Lassen sich die Befunde nicht beheben (z. B. Zeilen eines gestohlenen Geräts nach seiner Sperre), mit --despite-device-findings verschlüsseln: Dann steht ihre Zahl sichtbar im Siegel.`,
      'pin-store': `Die Datei mit den gemerkten Fingerabdrücken ist beschädigt: ${detail}. Bitte prüfen oder löschen (dann gilt jede Akte wieder als erster Kontakt).`,
      'signing-key-swapped': `Der Signaturschlüssel in case.json passt nicht zum verschlüsselten Schlüssel der Akte. Jemand hat ihn ausgetauscht. Nichts wurde signiert.`,
      'state-changed': `Der öffentliche Teil der Akte wurde geändert (${detail}), verglichen mit dem, was der verschlüsselte Signaturschlüssel festhält. Nichts wurde signiert.`,
      signature: `${SIGNATURE_DE[detail] ?? detail} Nichts wurde geändert.`,
      'step-waiting': `Der Schritt ist noch nicht fertig (Grund: ${stepWhyDe(detail)}). Bitte löschen Sie nichts, auch nicht \`seal.pending.json\`. Sorgen Sie für freien Platz und Schreibrechte und starten Sie dann \`case check\`. Das beendet den Schritt, wenn es möglich ist. Ist danach kein Schritt mehr offen und nichts geändert, wiederholen Sie den Befehl.`,
      locked: `Ein anderer Lauf ändert die Akte gerade (Sperrdatei ${detail} im Akten-Ordner). Bitte versuchen Sie es gleich noch einmal. Läuft kein anderer Lauf mehr, übernimmt der nächste Lauf die Sperre: sofort, wenn sie von diesem Rechner und einem beendeten Prozess stammt, sonst nach spätestens 15 Minuten.`,
      'work-left': `In der Akte liegen noch unverschlüsselte Arbeitsordner von fehlgeschlagenen Erfassungen: ${detail}. Bitte erst ansehen und entfernen (oder neu erfassen); sonst blieben sie nach dem Löschen lesbar.`,
    })[reason],
  badSearch: 'Für search: zuerst den Suchbegriff (in Anführungszeichen, wenn er Leerzeichen hat), dann optional Ordner oder --case <Akte>. --limit ist eine Zahl von 1 bis 1000.',
  badProxy: 'Proxy ungültig. Bitte so angeben: --proxy socks5://127.0.0.1:9050 (nur SOCKS5, mit Port, ohne Benutzername und Passwort). --direct-time-sync geht nur zusammen mit --proxy und ohne --no-time-sync.',
  proxyReady: (proxy) => `Netzweg: alle Abrufe über den Proxy ${proxy} (Namen löst der Proxy auf)`,
  proxyMissing: (proxy, reason) => `Der Proxy ${proxy} antwortet nicht: ${reason}\nEs wurde nichts abgerufen. Läuft Tor? (Tor: Port 9050, Tor Browser: Port 9150)`,
  clockOffProxy: 'Zeit: nur Rechneruhr. Zeitserver nutzen UDP, und das geht nicht über den Proxy. Der Zeitstempel läuft über den Proxy und bestätigt die Zeit. Bitte die Rechneruhr prüfen. (Ausnahme: --direct-time-sync)',
  clockDirect: 'Achtung: Der Zeitserver wird direkt gefragt (--direct-time-sync). Er sieht Ihre IP zum Zeitpunkt der Erfassung, aber nicht die Seite.',
  directPathRisk: 'Achtung: Netzweg direkt. Die Seiten, Zeitserver und Zeitstempelstellen sehen Ihre IP. Für Hochrisiko: --proxy socks5://127.0.0.1:9050 (Tor).',
  badCase: 'Für case: keygen, init, add, remove, note, hand-over, receive, role, device, check, prove, verify-proof, encrypt, open, reseal, rekey, sign, destroy, selectors, report oder migrate, dann die Akte (bzw. die Beweisdatei). add, remove und prove brauchen dazu den Beleg; selectors add und remove mindestens einen Wert. hand-over braucht --to; role braucht --actor und --role (--revoke nur bei role). device braucht add <Datei> oder revoke <Geräte-Kennung>; --device-kind (capture, case-keeping, custody-store, review) und --label nur bei device add, --reason (lost, retired, compromised, other) nur bei device revoke. --to nur bei hand-over und device add, --location nur bei hand-over, receive und open. --signing-passphrase nur bei init, sign, device und migrate. --despite-device-findings nur bei encrypt. --event ist eine Zahl ab 1 und nur bei prove und receive erlaubt. --role nur mit einer dieser Rollen: investigator, examiner, custodian, recipient. --case und --out nicht zusammen.',
  caseDone: (action, seq, members, root) =>
    `Akte: ${CASE_ACTIONS.de[action] ?? action} (Ereignis ${seq}, ${members} Beleg(e), Wurzel ${root.slice(0, 16)}…)`,
  caseOpened: (dir, id) => `Neue Akte ${id} in ${dir}`,
  casePrivateRecordInPlainCase: 'Achtung: Die Akte ist nicht verschlüsselt. Die private Aufzeichnung (--private-record) liegt dann in der Akte und wird mit ihr weitergegeben. Verschlüsseln Sie die Akte (case encrypt), bevor Sie sie weitergeben.',
  casePrivateRecordLeft: (capture) => `Hinweis: Die private Aufzeichnung von ${capture} wurde nicht in die Akte übernommen. Eine unverschlüsselte Akte wird so weitergegeben, wie sie ist. Wenn Sie sie trotzdem mitnehmen wollen: --private-record. Sie bleibt neben dem Beleg liegen.`,
  caseStamped: (seq, time) => `      Ereignis ${seq} mit Zeitstempel vom ${time}`,
  caseStampFailed: (seq) => `      Ereignis ${seq}: Zeitstempel nicht erhalten. Das Ereignis ist trotzdem vermerkt.`,
  caseProblem: (reason, detail, entry) =>
    ({
      'not-a-case': `Das ist keine Akte (case.json fehlt oder ist unlesbar): ${detail}`,
      exists: `Der Ordner ist nicht leer. Eine neue Akte braucht einen leeren oder neuen Ordner: ${detail}`,
      broken: detail === LOG_MISSING ? de.caseLogMissing : detail === LOG_MISSING_KEY ? `${de.caseLogMissing} ${deSignatureFinding(KEY_WITHOUT_EVENT)}` : detail.startsWith(SIGNATURE_WRONG) ? `Die Signatur der Akte stimmt nicht; es wird nichts geschrieben: ${findingsIn(detail.slice(SIGNATURE_WRONG.length), deSignatureFinding)}` : `Das Akten-Protokoll ist beschädigt; es wird nichts angehängt: ${detail}`,
      'bad-capture': `Kein gültiger Beleg-Ordner (oder er besteht die Prüfung nicht): ${detail}`,
      'not-found': `Dieser Beleg ist nicht in der Akte: ${detail}`,
      duplicate: `Dieser Beleg ist schon in der Akte: ${detail}`,
      'no-handover': `Es gibt keine offene Übergabe der Akte, auf die dieser Empfang antworten kann${detail === '' ? '' : ` (${detail})`}.`,
      'which-handover': `Mehrere Übergaben sind offen (Ereignis ${detail}). Geben Sie mit --event an, welche Sie empfangen.`,
      'bad-device': `Gerät nicht möglich: ${detail}`,
      incomplete: `Dieser Ordner ist als unfertig markiert (.incomplete): Dort schreibt gerade ein anderer Lauf, oder ein Lauf wurde hart beendet bzw. konnte nicht zurückgenommen werden. Er zählt nicht als Akte. Läuft dort nichts mehr, löschen Sie die Markierung .incomplete und was das Werkzeug dort angelegt hat (oder den ganzen Ordner, wenn er nur dafür da war), oder nehmen Sie einen neuen Ordner: ${detail}`,
      'storage-findings': `In der Ablage der Akte liegen Dateien, die zu keiner Zeile gehören oder die dieses Werkzeug dort nicht schreibt. Solange das so ist, nimmt die Akte nichts mehr an, damit so eine Datei nie wie ein Teil einer späteren Zeile aussieht. Die Akte bleibt lesbar und prüfbar; case check zeigt jede Datei mit ihrer Art. Weiterarbeiten können Sie in einer neuen Akte (case init), in der eine Notiz auf diese verweist. Betroffen: ${deLabels(detail)}`,
      'move-failed': `Umzug bzw. Öffnen ist gescheitert (z. B. keine Schreibrechte oder Laufwerk voll). Was das Werkzeug im Ziel abgelegt hatte, wurde zurückgenommen: ${detail}`,
      'work-changed': `Während des Laufs hat ein anderes Programm etwas im Arbeitsordner des Werkzeugs geändert: ${detail}. Die Akte wurde nicht abgelegt. Der Arbeitsordner wurde mit allem darin gelöscht, Teilschlüssel auch. Bitte noch einmal starten.`,
      'foreign-left': `Umzug bzw. Öffnen ist gescheitert. Das Werkzeug hat zurückgenommen, was sicher von ihm stammt. Bei diesen Einträgen ist das nicht sicher (von jemand anderem angelegt, seitdem geändert oder nicht lesbar); sie bleiben deshalb liegen: ${detail}. Dort können Inhalte der Akte aus diesem Lauf liegen, bei case open entschlüsselte. Die Markierung .incomplete bleibt, und jeder Befehl lehnt den Ordner ab, bis Sie ihn aufräumen.`,
      unmarked: `Umzug bzw. Öffnen ist gescheitert, und das Zurücknehmen ist nicht ganz gelungen. Achtung: Die Markierung .incomplete fehlt und ließ sich nicht neu anlegen: ${detail}. Dort können Inhalte der Akte aus diesem Lauf liegen, bei case open entschlüsselte. Andere Befehle erkennen den Ordner vielleicht nicht als unfertig. Benutzen Sie ihn nicht als Akte, und räumen Sie ihn auf.`,
      'marker-unknown': `Umzug bzw. Öffnen ist gescheitert, und das Zurücknehmen ist nicht ganz gelungen. Achtung: Ob die Markierung .incomplete da ist, konnte nicht geprüft werden: ${detail}. Dort können Inhalte der Akte aus diesem Lauf liegen, bei case open entschlüsselte. Fehlt sie, erkennen andere Befehle den Ordner nicht als unfertig. Benutzen Sie ihn nicht als Akte, und räumen Sie ihn auf.`,
      'key-share': `Im Beleg-Ordner liegt mindestens ein Teilschlüssel einer Akte (oder eine Datei, die so aussieht). Der Beleg wurde deshalb nicht aufgenommen, denn aus der Ablage lässt sich nichts mehr löschen. Nehmen Sie die Datei heraus, bewahren Sie sie getrennt auf, und starten Sie noch einmal: ${detail}`,
      'key-share-move': `In einem Beleg liegt mindestens ein Teilschlüssel einer Akte (oder eine Datei, die so aussieht). Es wurde nichts umgezogen, denn aus der neuen Ablage lässt sich nichts mehr löschen. Nehmen Sie die Datei heraus, bewahren Sie sie getrennt auf, und starten Sie noch einmal: ${detail}`,
      'special-file': `In der Akte liegt ein Link oder eine besondere Datei: ${detail}. Der Inhalt liegt woanders und lässt sich nicht sicher prüfen. Nichts wurde verschlüsselt. Bitte den Eintrag entfernen oder durch die echte Datei ersetzen.`,
      'step-damaged': `Ein Schritt ist in der Akte nur teilweise gespeichert, oder er wurde verändert. Er lässt sich nicht fertigstellen. Holen Sie die Akte aus einer Sicherung. Legen Sie den beschädigten Akten-Ordner vorher beiseite, und kopieren Sie die Sicherung nicht darüber. Betroffen: ${stepDamage(detail, 'de')}`,
      unreadable: `Ein Teil der Akte ist nicht lesbar. Prüfen Sie die Leserechte und das Laufwerk, und starten Sie den Befehl noch einmal: ${detail}`,
      'newer-steps': `In der Ablage liegen neuere Versions-Ordner, die im Inhaltsverzeichnis (inventory.json) noch fehlen. Vielleicht ist ein Abgleich oder eine Kopie nicht fertig. Warten Sie, bis alles fertig ist, oder kopieren Sie die Akte noch einmal vollständig. Hilft das nicht, löschen Sie nichts, und vergleichen Sie die Akte mit einer anderen Kopie. Einer älteren Sicherung fehlen vielleicht die neueren Ereignisse. Betroffen: ${detail}`,
      'foreign-entry': `${CASE_MISMATCH.de} Gefunden: ${detail}`,
      'not-real': NOT_REAL.de(detail),
      'move-encrypted': `Diese Akte ist verschlüsselt. Sie braucht keinen Umzug. Es wurde nichts umgezogen: ${detail}`,
      'sign-first': `Der Signaturschlüssel der Akte ist nicht fertig angelegt, oder er wurde entfernt. Ihr Befehl wurde nicht ausgeführt. ${SIGN_FIRST.de}`,
      'moved-already': `Diese Akte ist schon in der neuen Ablage. Ein Umzug ist nicht nötig: ${detail}`,
      'maybe-saved': `Beim Speichern ist ein Fehler aufgetreten (${detail}). ${maybeSaved(entry, 'de')}`,
      'not-passed': `Die Akte besteht ihre Prüfung nicht. Es wurde nichts umgezogen. Was nicht stimmt, zeigt case check: ${detail}`,
      'not-intact': `Die Akte ist nicht unversehrt (case check fehlgeschlagen); nichts wurde verschlüsselt: ${findingsIn(detail, deSignatureFinding)}`,
      encrypted: `Diese Akte ist verschlüsselt. Dieser Schritt geht nur in einer geöffneten Kopie (case open) oder, wo vorgesehen, mit dem Schlüssel der Akte: ${detail}`,
      legacy: `Diese Akte hat noch das ältere Ordner-Format. Sie lässt sich prüfen, aber nicht mehr ergänzen. Bitte zuerst in das neue Format umziehen: print-to-pdf case migrate ${detail} <neuer Ordner>`,
      'confirm-device': `Bitte den Fingerabdruck des Geräts mit --confirm bestätigen. Vergleichen Sie ihn vorher auf einem anderen Weg (vorlesen, Papier): ${detail}`,
    })[reason],
  plainSignProblem: (reason, detail) =>
    ({
      'weak-passphrase': `Das Signatur-Passwort ist zu kurz (mindestens ${detail} Zeichen).`,
      'wrong-passphrase': `Der Signaturschlüssel der Akte lässt sich mit diesem Passwort nicht öffnen. Das Passwort ist falsch, oder die Datei ist beschädigt: ${detail}`,
      'no-key': `Diese Akte hat keinen Signaturschlüssel. Anlegen mit: print-to-pdf case sign <Akte> --signing-passphrase keychain:<Name> (${detail})`,
      'needs-passphrase': `Diese Akte ist signiert. Zum Umziehen bitte das Passwort ihres Signaturschlüssels angeben: --signing-passphrase keychain:<Name> oder env:<VARIABLE> (${detail})`,
      'has-key': `Diese Akte hat schon einen Signaturschlüssel: ${detail}`,
      damaged: `Der Signaturschlüssel der Akte ist beschädigt oder passt nicht zur Akte: ${detail}`,
      'cut-short': `Diese Akte hat eine Schlüsseldatei, aber keine Signatur. Entweder wurden Signaturen entfernt, oder das Anlegen des Schlüssels wurde abgebrochen. Nicht signieren, bevor Sie mit einer vertrauenswürdigen Kopie verglichen haben. Nur wenn die Akte sicher nie signiert war: Legen Sie die Datei beiseite und starten Sie case sign noch einmal: ${detail}`,
      'key-field-removed': `Die Akte hat Signaturen, aber case.json nennt keinen Signaturschlüssel. Er wurde wahrscheinlich entfernt. Es wurde nichts signiert. Bitte mit einer vertrauenswürdigen Kopie vergleichen: ${keyRemoved(detail, 'de')}`,
      'finish-later': `Der Signaturschlüssel ist noch nicht fertig angelegt. Bitte nichts löschen, auch nicht casekey/signing.age. Starten Sie case sign mit demselben Passwort noch einmal; das stellt den Schlüssel fertig: ${detail}`,
      'init-cut-short': `Das Anlegen der Akte wurde abgebrochen. Sie hat noch kein Ereignis. Bitte die Akte in einem neuen Ordner neu anlegen: ${detail}`,
      'init-key-left': de.signStopped('left', 'case', detail),
    })[reason],
  plainSigned: (fp, seq, created) => `${created ? 'Signaturschlüssel angelegt. ' : ''}Stand der Akte bis Ereignis ${seq} signiert.\n        Fingerabdruck der Akte: ${fp}\n        Geben Sie den Fingerabdruck auf einem anderen Weg weiter (Papier, Telefon).`,
  caseDeviceAdded: (seq, fp) => `Gerät eingetragen (Ereignis ${seq}, signiert). Fingerabdruck: ${fp}`,
  caseDeviceRevoked: (seq, id) => `Gerät ${id} gesperrt (Ereignis ${seq}, signiert). Was es danach signiert, zählt nicht; Früheres nur mit Zeitstempel vor der Sperre.`,
  caseDeviceNeedsPassphrase: 'Für eine unverschlüsselte Akte braucht case device den Signaturschlüssel der Akte: --signing-passphrase keychain:<Name>. Eine verschlüsselte Akte öffnen Sie wie bei case sign (--passphrase, --identity, --share …).',
  caseOpenRecorded: (action, seq) => `Das Öffnen steht jetzt im Protokoll der verschlüsselten Akte (Ereignis ${seq}: ${action}, signiert).`,
  caseOpenNoCopy: (target) => `Die offene Kopie konnte aber nicht angelegt werden (Grund folgt): ${target}`,
  caseOpenStoppedNoCopy: (target) => `Abgebrochen. Die offene Kopie wurde nicht angelegt: ${target}`,
  caseStopIncomplete: (target) => `Abgebrochen. Das Zurücknehmen ist nicht ganz gelungen; die Markierung .incomplete bleibt, und jeder Befehl lehnt den Ordner ab, bis Sie ihn aufräumen: ${target}. Dort können Inhalte der Akte aus diesem Lauf liegen, bei case open entschlüsselte.`,
  caseStopUnmarked: (target, left) => `Abgebrochen. Das Zurücknehmen ist nicht ganz gelungen. Achtung: Die Markierung .incomplete fehlt und ließ sich nicht neu anlegen: ${target}${left.length > 0 ? ` (${left.join(', ')})` : ''}. Dort können Inhalte der Akte aus diesem Lauf liegen, bei case open entschlüsselte. Andere Befehle erkennen den Ordner vielleicht nicht als unfertig. Benutzen Sie ihn nicht als Akte, und räumen Sie ihn auf.`,
  caseStopMarkerUnknown: (target, left) => `Abgebrochen. Das Zurücknehmen ist nicht ganz gelungen. Achtung: Ob die Markierung .incomplete da ist, konnte nicht geprüft werden: ${target}${left.length > 0 ? ` (${left.join(', ')})` : ''}. Dort können Inhalte der Akte aus diesem Lauf liegen, bei case open entschlüsselte. Fehlt sie, erkennen andere Befehle den Ordner nicht als unfertig. Benutzen Sie ihn nicht als Akte, und räumen Sie ihn auf.`,
  caseStorageMissing: (folder) => `Der Speicherordner fehlt: ${folder}`,
  caseStopLeft: (target, left) => `Abgebrochen. Bei diesen Einträgen in ${target} ist nicht sicher, dass sie vom Werkzeug stammen (von jemand anderem angelegt, seitdem geändert oder nicht lesbar); sie bleiben deshalb liegen: ${left.join(', ')}. Dort können Inhalte der Akte aus diesem Lauf liegen, bei case open entschlüsselte. Die Markierung .incomplete bleibt, und jeder Befehl lehnt den Ordner ab, bis Sie ihn aufräumen.`,
  caseOpenMaybeRecorded: (source) => `Abgebrochen. Das Öffnen steht womöglich schon im Protokoll der verschlüsselten Akte; eine offene Kopie wurde nicht angelegt. Prüfen mit: case check ${source}`,
  chainLeftoversSetAside: (files) => `Nicht in die Akte übernommen: Zeitstempel bzw. Signaturen, die zu keiner Zeile der Verwahrkette gehören (Rest eines abgebrochenen Laufs). Sie bleiben, wo sie sind: ${files.join(', ')}`,
  caseOpenNotRecorded: (why, oldFormat) => oldFormat ? 'WARNUNG Das Öffnen steht nicht im Protokoll der Akte. Das Format der Akte (Version 0.18) nimmt keine Einträge auf. Ob jemand die Akte ausgetauscht hat, ist nicht zu erkennen. Vergleichen Sie zuerst den Inhalt mit einer vertrauenswürdigen Kopie. Danach „case rekey“ nutzen: Das bringt die Akte in das neue Format und signiert, was jetzt darin steht.' : why.includes(NO_SIGNING_KEY) ? `WARNUNG Das Öffnen steht nicht im Protokoll der Akte. ${de.cryptProblem('not-anchored', NO_SIGNING_KEY)}` : `WARNUNG Das Öffnen konnte nicht im Protokoll der Akte vermerkt werden (${why}). Die Akte wurde trotzdem geöffnet. Mit der Akten-Passphrase, den Anteilen oder --case-fingerprint wird es vermerkt.`,
  caseEventNotStamped: 'HINWEIS Dieses Ereignis einer verschlüsselten Akte hat keinen eigenen Zeitstempel. Es ist durch die Signatur der Akte geschützt; der Zeitstempel des nächsten Belegs liegt danach.',
  rekeyOldNotRecorded: 'HINWEIS Die alte Akte ist älter oder hat keinen Signaturschlüssel; dort steht die Neu-Verschlüsselung nicht im Protokoll. Die neue Akte vermerkt sie.',
  rekeyOldNotWritable: (dir, code) => `HINWEIS Das Original lässt sich nicht beschreiben (${code}): ${dir}. Dort steht die Neu-Verschlüsselung nicht im Protokoll. Die neue Akte ist fertig und vermerkt sie.`,
  rekeyOldFailed: (dir, detail) => `HINWEIS Der Vermerk im Original ist gescheitert (${detail}): ${dir}. Dort steht die Neu-Verschlüsselung nicht im Protokoll. Die neue Akte ist fertig und vermerkt sie.`,
  rekeyOriginalChanged: (dir, detail, fingerprint) => `WARNUNG Während des Umschlüsselns hat sich in der alten Akte etwas geändert, oder sie war danach nicht mehr lesbar: ${detail}. In der neuen Akte kann etwas fehlen. Löschen Sie die alte Akte nicht: ${dir}. Bitte ansehen.${fingerprint === undefined ? '' : ` Warten Sie, bis kein anderes Programm mehr in sie schreibt. Sind neue Erfassungen dazugekommen, bestätigen Sie diese zuerst mit 'case sign'. Dann noch einmal in einen neuen Ordner umschlüsseln. Geben Sie bei beiden Befehlen den Fingerabdruck der alten Akte an: --case-fingerprint ${fingerprint}`}`,
  rekeyNotCompared: (dir) => `WARNUNG Die alte Akte wurde danach nicht noch einmal verglichen. Vielleicht ist inzwischen etwas Neues in ihr, das in der neuen Akte fehlt. Löschen Sie die alte Akte nicht: ${dir}`,
  caseDoneStopped: ({ target, fingerprint, plainShares, rekeyed, withoutNote }) =>
    [
      `Abgebrochen. Die neue Akte ist fertig und bleibt: ${target}. Ihr Fingerabdruck: ${fingerprint}. Dieses Gerät hat ihn vielleicht noch nicht gespeichert; prüfen Sie die neue Akte mit --case-fingerprint${rekeyed ? ' und --replace-pin' : ''}.`,
      ...(plainShares.length === 0 ? [] : [`Teilschlüssel liegen hier: ${plainShares.join(', ')}.`]),
      ...(withoutNote === undefined ? [] : [`Im Original fehlt der Vermerk zur Neu-Verschlüsselung: ${withoutNote}`]),
    ].join(' '),
  encryptNotPlaced: (detail) => `Die verschlüsselte Akte konnte nicht abgelegt werden (z. B. keine Schreibrechte oder Laufwerk voll): ${detail}. Alles aus diesem Lauf wurde zurückgenommen, auch Teilschlüssel.`,
  plainTextLeft: (folder, why) => `ACHTUNG Ein privater Zwischenordner ließ sich nicht löschen (${why}). Darin kann Ihre Akte unverschlüsselt liegen. Bitte löschen Sie ihn selbst: ${folder}`,
  pdfCopyLeft: (folder, why) => `ACHTUNG Ein privater Zwischenordner ließ sich nicht löschen (${why}). Darin kann eine unverschlüsselte Kopie des PDFs liegen. Bitte löschen Sie ihn selbst: ${folder}`,
  encryptLeft: ({ target, left, beside, marker }, stopped) =>
    [
      `${stopped ? 'Abgebrochen.' : 'Die verschlüsselte Akte konnte nicht abgelegt werden.'} Das Zurücknehmen ist nicht ganz gelungen.`,
      ...(left.length === 0 ? [] : [`Diese Einträge in ${target} stammen nicht sicher vom Werkzeug und bleiben liegen: ${left.join(', ')}.`]),
      ...(beside.length === 0 ? [] : [`Achtung: In diesen Dateien kann ein Teilschlüssel im Klartext stehen. Sie wurden seitdem geändert oder verschoben oder ließen sich nicht löschen: ${beside.join(', ')}. Bitte ansehen und selbst löschen.`]),
      marker === 'there'
        ? `Die Markierung .incomplete bleibt, und die case-Befehle lehnen diesen Ordner ab: ${target}. Entfernen Sie ihn vor einem neuen Versuch selbst (oder nur die Markierung und was das Werkzeug dort angelegt hat), oder nehmen Sie einen neuen Ordner.`
        : `Achtung: ${marker === 'missing' ? 'Die Markierung .incomplete fehlt und ließ sich nicht neu anlegen' : 'Ob die Markierung .incomplete da ist, konnte nicht geprüft werden'}: ${target}. Benutzen Sie diesen Ordner nicht als Akte, und räumen Sie ihn vor einem neuen Versuch selbst auf.`,
    ].join(' '),
  caseLogMissing: 'Das Protokoll der Akte fehlt oder ist leer. Jede Akte hat mindestens das Ereignis ‚angelegt‘. Vermutlich wurden Dateien gelöscht oder nicht vollständig kopiert. Holen Sie die Akte aus einer Sicherung.',
  caseBegun: (step, { signFirst, several }) => {
    const of = step.part === 'log' ? '' : ` Betrifft den Beleg mit der Kennung ${step.captureId}.`;
    if (step.part === 'capture') {
      if (step.empty !== undefined) return `HINWEIS Warten Sie eine Minute. Das Hinzufügen eines Belegs wurde abgebrochen, bevor etwas gespeichert war. Wiederholen Sie \`case add\` nur mit diesem Beleg. Haben Sie ihn nicht mehr, können Sie diesen leeren Ordner löschen: ${step.empty}.${of}`;
      const from = step.stored === undefined ? '' : ` Haben Sie den Beleg-Ordner nicht mehr, geben Sie den Ordner aus der Ablage an: ${step.stored}.`;
      if (several) return `HINWEIS Warten Sie eine Minute. Mehrere Belege sind gespeichert, stehen aber nicht im Protokoll. Wahrscheinlich ist das Protokoll älter als die Belege. Dann holen Sie die Akte aus einer Sicherung, sonst fehlen Ereignisse. Nur wenn Sie sicher sind, dass die Aufnahme abgebrochen wurde: Wiederholen Sie \`case add\` nur mit diesem Beleg.${from}${of}`;
      return `HINWEIS Warten Sie eine Minute. Ein Beleg ist gespeichert, steht aber nicht im Protokoll. Entweder wurde die Aufnahme abgebrochen: Dann wiederholen Sie \`case add\` nur mit diesem Beleg.${from} Oder das Protokoll ist älter als der Beleg: Dann holen Sie die Akte aus einer Sicherung, sonst fehlen Ereignisse.${of}`;
    }
    const next = signFirst ? 'Was Sie als Nächstes tun, steht bei „Signatur der Akte“.' : 'Der nächste Befehl, der ins Protokoll der Akte schreibt, schließt den Schritt ab.';
    if (step.seq === undefined) return `HINWEIS Warten Sie eine Minute. Ein Schritt wurde beim Speichern abgebrochen. ${next}${of}`;
    if (step.part === 'log') return `HINWEIS Warten Sie eine Minute. Ein Schritt wurde beim Speichern abgebrochen. Ereignis ${step.seq} (${kindOf(CASE_ACTIONS, 'de', step.action)}) ist schon gespeichert. Wiederholen Sie diesen Befehl nicht, sonst steht das Ereignis doppelt im Protokoll. ${next}`;
    return `HINWEIS Warten Sie eine Minute. Zeile ${step.seq} der Verwahrkette (${kindOf(CUSTODY_ACTIONS, 'de', step.action)}) ist schon gespeichert. Wiederholen Sie diesen Befehl nicht.${of}`;
  },
  caseFilesLost: (captureId) => `Die Dateien des Belegs mit der Kennung ${captureId} fehlen in der Ablage. Holen Sie die Akte aus einer Sicherung.`,
  caseRestUnchecked: 'Der Rest der Akte wurde nicht geprüft.',
  casePartlyChecked: (capture) => `${capture}: Dieser Beleg wurde nicht vollständig geprüft.`,
  caseSignFirst: SIGN_FIRST.de,
  workFolderLeft: (folder, stored) => `HINWEIS ${stored ? 'Der Schritt ist gespeichert, aber ein' : 'Ein'} Arbeitsordner ließ sich nicht löschen. Darin können Kopien von Belegen liegen. Löschen Sie ihn, wenn kein anderer Befehl mehr läuft: ${folder}`,
  caseFinishedFirst: (step) => `Ein abgebrochener Schritt wurde zuerst fertiggestellt: ${step.part === 'log' ? (step.seq === undefined ? 'Protokoll der Akte' : `Ereignis ${step.seq} (${kindOf(CASE_ACTIONS, 'de', step.action)})`) : step.part === 'custody' && step.seq !== undefined ? `Zeile ${step.seq} der Verwahrkette (${kindOf(CUSTODY_ACTIONS, 'de', step.action)}), Beleg ${step.captureId}` : `Beleg ${step.captureId}`}.`,
  caseSigningKeyLinked: 'HINWEIS `casekey` ist ein Link auf einen anderen Ordner. Der Signaturschlüssel liegt damit nicht in der Akte, und in einer Kopie der Akte kann er fehlen. Signieren geht nur, solange der andere Ordner erreichbar ist. Löschen Sie dort nichts.',
  caseSigningKeyFile: (state, unchanged) =>
    state === 'no-folder'
      ? 'HINWEIS Unter `casekey` liegt etwas, das kein Ordner ist. Dort kann keine Schlüsseldatei liegen, und die Akte lässt sich nicht signieren. Legen Sie es beiseite. Hatte die Akte einen Signaturschlüssel, holen Sie `casekey/signing.age` aus einer Sicherung.'
      : state === 'unreadable'
      ? `HINWEIS ${unchanged ? 'Die Akte ist unverändert, aber die' : 'Die'} Schlüsseldatei \`casekey/signing.age\` ist nicht lesbar. Neue Signaturen sind damit nicht möglich. Prüfen Sie die Leserechte, oder holen Sie die Datei aus einer Sicherung.`
      : `HINWEIS ${unchanged ? 'Die Akte ist unverändert, aber der' : 'Der'} Signaturschlüssel fehlt oder ist beschädigt. Neue Signaturen sind damit nicht möglich. Holen Sie \`casekey/signing.age\` aus einer Sicherung.`,
  caseKeyShares: (search) => [
    ...search.groups.map((g) => `ACHTUNG In diesem Ordner liegen offene Teilschlüssel der verschlüsselten Akte ${g.caseId} (Schlüssel ${g.keySha256.slice(0, 8)}…): ${SHARE_COUNT.de(g)} Dateien: ${g.files.join(', ')}`),
    ...search.lookalikes.map((f) => `ACHTUNG Diese Datei sieht aus wie ein Teilschlüssel, aber ihre Angaben sind ungültig: ${f}`),
    ...(looseShareFiles(search).length === 0 ? [] : [`        Nehmen Sie diese Dateien aus dem Ordner: ${looseShareFiles(search).join(', ')}. Bewahren Sie die Teile getrennt voneinander auf.`]),
    ...(search.captures.length === 0 ? [] : [`        Diese Belege in der Akte enthalten Teilschlüssel: ${search.captures.join(', ')}. Löschen Sie dort nichts, das beschädigt die Ablage. Geben Sie diese Akte nicht weiter.`]),
    ...rekeyLines(search, 'de'),
    ...(search.unsearched.length === 0 ? [] : [`HINWEIS Nicht nach Teilschlüsseln durchsucht (nicht lesbar): ${search.unsearched.join(', ')}`]),
  ],
  openedKeyShares: (search) => [
    `ACHTUNG Belege in der geöffneten Akte enthalten offene Teilschlüssel: ${search.captures.join(', ')}. Löschen Sie dort nichts, das beschädigt die Ablage. Geben Sie die geöffnete Akte nicht weiter.`,
    ...search.groups.map((g) => `        Verschlüsselte Akte ${g.caseId} (Schlüssel ${g.keySha256.slice(0, 8)}…): ${SHARE_COUNT.de(g)} Dateien: ${g.files.join(', ')}. Bringen Sie die verschlüsselte Akte ${g.caseId} mit case rekey auf neue Schlüssel.`),
    ...(search.lookalikes.length === 0 ? [] : [`        ${unknownCaseOpened.de(search.lookalikes)}`]),
    `       ${SHARES_REKEY.de}`,
  ].join('\n'),
  stateNotRemembered: (dir) => `ACHTUNG Der Befehl ist gelungen, aber dieses Gerät hat sich den Stand der Akte nicht gemerkt: case.json oder seal.jsonl fehlt oder ist nicht lesbar (${dir}). Führen Sie case check aus. Das Gerät erkennt sonst vielleicht nicht, wenn jemand eine ältere Fassung zurücklegt.`,
  signStopped: (what, making, dir) =>
    what === 'finish-later'
      ? de.plainSignProblem('finish-later', dir)
      : making === 'case'
        ? what === 'left'
          ? `Das Anlegen der Akte wurde abgebrochen. Sie hat noch kein Ereignis. Die Datei casekey/signing.age ließ sich nicht wieder entfernen. Mit ihr wurde nichts signiert. Bitte die Akte in einem neuen Ordner neu anlegen: ${dir}`
          : de.plainSignProblem('init-cut-short', dir)
        : what === 'taken-back'
          ? `Abgebrochen. Die Akte hat keinen neuen Signaturschlüssel und ist wie vorher: ${dir}`
          : `Abgebrochen. Die neue Datei casekey/signing.age ließ sich nicht wieder entfernen. Mit ihr wurde nichts signiert. Legen Sie die Datei beiseite, und starten Sie case sign noch einmal: ${dir}`,
  caseSignatures: (fp, upTo, after) => `Signatur der Akte: gültig bis Ereignis ${upTo}${after > 0 ? `; danach ${after} Ereignis(se) ohne Signatur (bestätigen mit case sign)` : ''}. Fingerabdruck ${fp}`,
  caseSignatureProblem: (text) => `FEHLER  Signatur der Akte: ${deSignatureFinding(text)}`,
  storageFinding: (kind, file) => `${kind === 'strange' ? 'Ablage (OCFL), Datei, die dieses Werkzeug dort nicht schreibt' : 'Ablage (OCFL), Datei, die zu keiner Zeile gehört'}: ${deLabels(file)}`,
  signatureFinding: (text) => deSignatureFinding(text),
  caseCheckFailedHint: 'die Akte besteht ihre Prüfung nicht (siehe case check)',
  caseSignatureLeftovers: (n) => `HINWEIS ${n} Signaturdatei(en) passen zu keiner Zeile (z. B. Rest eines abgebrochenen Laufs) und werden nicht berücksichtigt.`,
  caseRegisterUnconfirmed: (seqs) => `HINWEIS Geräte-Register (Ereignis ${seqs.join(', ')}) ist hier nicht signiert bestätigbar: Die Akte hat keinen eigenen Signaturschlüssel (z. B. geöffnete Arbeitskopie). Es ist nur eine Angabe; maßgeblich ist die verschlüsselte Akte.`,
  caseFingerprintMismatch: (expected, found) => `FEHLER  Der Fingerabdruck der Akte passt nicht: erwartet ${expected}, gefunden ${found}.`,
  caseCheckOk: (members, events, root, stamped) => `OK      Akte vollständig und unverändert: ${members} Beleg(e), ${events} Ereignis(se), ${stamped} mit Zeitstempel. Wurzel ${root}`,
  caseCheckBad: 'FEHLER  Die Akte ist nicht vollständig oder nicht unverändert:',
  caseCheckDetail: (kind, detail) =>
    `        ${{ missing: 'fehlt (ohne Austragen):', unlisted: 'nicht im Protokoll (ohne Aufnahme):', changed: 'geändert seit der Aufnahme:', invalid: 'besteht die Beleg-Prüfung nicht:', stamps: 'Zeitstempel ungültig:', log: 'Protokoll:', custody: 'Verwahrkette passt nicht zum Stand im Akten-Protokoll (gekürzt oder umgeschrieben):', storage: 'Ablage (OCFL):', strange: 'Ablage (OCFL), Datei, die dieses Werkzeug dort nicht schreibt:', orphan: 'Ablage (OCFL), Datei, die zu keiner Zeile gehört:' }[kind]} ${deLabels(detail)}`,
  proofOk: (id, size, time, manifest) =>
    `OK      Der Beleg ${id} gehört zur Akte (einer von ${size})${time === undefined ? ', ohne Zeitstempel' : `, Zeitstempel vom ${time}`}${manifest === undefined ? '' : manifest === 'matches' ? '; der Beleg-Ordner passt' : ''}.`,
  proofBad: (problem, detail) =>
    `FEHLER  Der Beweis stimmt nicht: ${
      {
        format: 'keine gültige Beweisdatei',
        'event-changed': 'das Akten-Ereignis im Beweis wurde verändert',
        'event-mismatch': 'Ereignis und Beweis passen nicht zusammen',
        path: 'der Prüfpfad führt nicht zur Wurzel',
        stamp: `Zeitstempel ungültig${detail === undefined ? '' : ` (${detail})`}`,
        folder: 'der Beleg-Ordner ist nicht der im Beweis genannte',
      }[problem ?? 'format']
    }`,
  badProfile: 'Schutzstufe unbekannt. Möglich sind: standard, elevated (erhöht) oder high-risk (hochrisiko).',
  profileInfo: (level, planned) => {
    const name = { standard: 'Standard', elevated: 'Erhöht', 'high-risk': 'Hochrisiko' }[level];
    const what: Record<PlannedProtection, string> = {
      'encrypted-case': 'automatische Verschlüsselung der Akte (heute von Hand: case encrypt)',
      'capture-into-case': 'Erfassung direkt in die verschlüsselte Akte',
      'neutral-names': 'neutrale Ordner- und Dateinamen',
      'refuse-synced-folders': 'Ablehnung von Cloud-Ordnern',
      'no-outside-traces': 'keine Spuren außerhalb der Akte',
      'hardware-token': 'Schlüssel auf Hardware-Token',
      'encrypted-private-record': 'verschlüsselte private Aufzeichnung',
    };
    if (planned.length === 0) return `Schutzstufe: ${name}`;
    return [
      `Schutzstufe: ${name}`,
      `ACHTUNG: Diese Stufe sieht Schutz vor, den das Werkzeug noch NICHT bietet: ${planned.map((p) => what[p]).join(', ')}.`,
      'Die Belege werden unverschlüsselt und mit lesbaren Namen gespeichert. Bitte schützen Sie den Zielordner selbst (z. B. verschlüsselter Container) und lesen Sie die Hinweise zur Sicherheit in der Anleitung.',
    ].join('\n');
  },
  badWaczKey: '--wacz-key braucht einen Verweis wie keychain:Name oder env:VARIABLE (nicht den Schlüssel selbst). Für wacz-key: eine Datei angeben, die es noch nicht gibt.',
  waczKeyWritten: (file, pub, sha) =>
    [
      `Neuer Schlüssel gespeichert in ${file} (nur für Sie lesbar).`,
      'Bitte jetzt in den Schlüsselbund oder einen Passwort-Speicher übernehmen und die Datei danach löschen.',
      `Öffentlicher Schlüssel (zum Veröffentlichen): ${pub}`,
      `SHA-256 des öffentlichen Schlüssels: ${sha}`,
    ].join('\n'),
  waczKeyProblem: (reason) => `Der Schlüssel zum Signieren der WACZ ist nicht nutzbar: ${reason}. Es wird nichts gespeichert.`,
  waczSigned: (sha) => `      WACZ signiert (Schlüssel ${sha.slice(0, 16)}…)`,
  stampsExtra: (names, failed) => `      Weitere Zeitstempel: ${names.length === 0 ? 'keine' : names.join(', ')}${failed.length === 0 ? '' : `; nicht erhalten: ${failed.join(', ')}`}`,
  waczSignatureLine: (file, status, detail) => `        ${file}: Signatur ${status === 'valid' ? `gültig (Schlüssel ${detail})` : `UNGÜLTIG (${detail})`}`,
  waczKeyRead: (ref) => `Schlüssel zum Signieren der WACZ gelesen aus ${ref}`,
  extraStampLine: (file, status, detail) => `        ${file}: weiterer Zeitstempel ${status === 'valid' ? 'gültig' : 'UNGÜLTIG'} (${detail})`,
  badAction: 'Für custody: --action mit einer dieser Arten: validated, exported, handed-over (mit --to), received, copied, redacted-copy, deleted, note – oder --list bzw. --stamp-missing. --role nur mit einer dieser Rollen: investigator, examiner, custodian, recipient. Freie Angaben höchstens 200 Zeichen; --event ist eine Ereignis-Nummer.',
  custodyAdded: (seq, action, file) => `Verwahrkette: Ereignis ${seq} (${action}) angehängt an ${file}`,
  custodyProblem: (reason, detail) =>
    ({
      'no-chain': `Keine Verwahrkette gefunden (${detail}). Belege vor Version 0.11 haben keine; eine nachträgliche „captured“-Zeile wäre unwahr.`,
      broken: `Die Verwahrkette ist beschädigt (${detail}). Es wird nichts angehängt.`,
      'no-manifest': 'Im Beleg fehlt manifest.json.',
      'no-handover': `Es gibt keine offene Übergabe, auf die dieser Empfang antworten kann${detail === '' ? '' : ` (${detail})`}. Ein Empfang braucht eine Übergabe (--action handed-over --to …).`,
      'which-handover': `Mehrere Übergaben sind offen (Ereignis ${detail}). Geben Sie mit --event an, welche Sie empfangen.`,
      'bad-result': `Das Ergebnis lässt sich nicht lesen (keine Datei bzw. kein Beleg): ${detail}`,
    })[reason],
  custodyCaseHead: (seq) => `        Akte: Ereignis ${seq} vermerkt den neuen Stand der Kette.`,
  receiptWritten: (file) => `Quittung geschrieben: ${file} (Zeile, Prüfsummen und Zeitstempel für die Gegenseite)`,
  custodyListHeader: (file) => `Verwahrkette ${file}\n  Nr.  Zeit                       Ereignis       Wer                  Angaben  (Zeitstempel)`,
  custodyListRow: (seq, at, action, who, detail, stamps) => `  ${String(seq).padStart(3)}  ${at.padEnd(25)}  ${action.padEnd(13)}  ${(who === '' ? '–' : who).padEnd(19)}  ${detail}${stamps === 0 ? '  (ohne)' : `  (${stamps})`}`,
  custodyOpen: (seqs) => `        Offene Übergabe(n) ohne Empfang: Ereignis ${seqs.join(', ')}`,
  custodyUnlinked: (seqs) => `        Empfang ohne Bezug auf eine Übergabe (ältere Version): Ereignis ${seqs.join(', ')}`,
  custodyExtraInvalid: (count) => `        Achtung: ${count} weitere(r) Zeitstempel in der Verwahrkette passt nicht zu seiner Zeile.`,
  caseExtraInvalid: (count) => `        Achtung: ${count} weitere(r) Zeitstempel im Akten-Protokoll passt nicht zu seinem Ereignis.`,
  caseChainStampsInvalid: (count) =>
    count === 1
      ? '        Achtung: 1 weiterer oder nachträglicher Zeitstempel in den Verwahrketten passt nicht zu seiner Zeile.'
      : `        Achtung: ${count} weitere oder nachträgliche Zeitstempel in den Verwahrketten passen nicht zu ihrer Zeile.`,
  sealDeviceFindings: (count) => `ACHTUNG Beim Verschlüsseln hatte diese Akte ${count} ${count === 1 ? 'Gerätebefund' : 'Gerätebefunde'}. Welche es sind, zeigt case check der geöffneten Akte.`,
  caseAddEncrypted: 'Diese Akte ist verschlüsselt. Fertige Belege lassen sich nicht hineinkopieren. Neue Belege beim Speichern mit --case <Akte> erfassen, oder die Akte öffnen (case open), dort case add ausführen und wieder verschlüsseln.',
  stampMissingDone: (stamped, failed) =>
    `${stamped.length === 0 ? 'Kein Ereignis ohne Zeitstempel nachgeholt.' : `Zeitstempel nachgeholt für Ereignis ${stamped.join(', ')}. Diese Zeitstempel belegen nur, dass die Zeile spätestens jetzt bestand – nicht die Zeit des Ereignisses.`}${failed.length === 0 ? '' : ` Nicht erhalten für Ereignis ${failed.join(', ')}.`}`,
  caseOpenHandovers: (seqs) => `        Offene Übergabe(n) der Akte ohne Empfang: Ereignis ${seqs.join(', ')}`,
  caseRoleHint: (captureId, seq, kind, actor, role) => {
    const where = captureId === undefined ? `Akten-Protokoll, Ereignis ${seq}` : `Verwahrkette von ${captureId}, Ereignis ${seq}`;
    return kind === 'no-actor' ? `HINWEIS ${where}: keine Person genannt, obwohl die Akte Rollen zuweist.` : `HINWEIS ${where}: ${actor} handelt als ${role}, diese Rolle war zu der Zeit nicht zugewiesen.`;
  },
  caseRolesNote: '        Rollen werden festgehalten und geprüft, aber nicht erzwungen. Hinweise zeigen Abweichungen von der Zuweisung.',
  badDevice: 'Für device: init, show oder export <Datei>. Das Passwort nur als Verweis: --device-passphrase keychain:<Name> oder env:<VARIABLE> (oder in PRINT_TO_PDF_DEVICE_PASSPHRASE). --no-device nicht zusammen mit --device-passphrase.',
  deviceCreated: (id, fp, folder) => `Geräteschlüssel angelegt.\n        Gerät:          ${id}\n        Fingerabdruck:  ${fp}\n        Ordner:         ${folder}\n        Ab jetzt wird jedes Ereignis mit diesem Gerät signiert (etwa 2,5 s je Ereignis). Geben Sie den Fingerabdruck auf einem anderen Weg an die Schlüsselinhaber, damit sie das Gerät in die Akte eintragen.`,
  deviceShown: (id, fp, file) => `Gerät:          ${id}\nFingerabdruck:  ${fp}\nÖffentliche Datei: ${file}`,
  deviceNone: (folder) => `Dieses Gerät hat noch keinen Schlüssel (${folder}). Anlegen mit: print-to-pdf device init --device-passphrase keychain:<Name>`,
  deviceExported: (file, fp) => `Öffentlicher Geräte-Datensatz geschrieben: ${file}\n        Fingerabdruck: ${fp}`,
  deviceProblem: (reason, detail) =>
    reason === 'exists' ? `Dieses Gerät hat schon einen Schlüssel (${detail}). Er wird nie ersetzt.`
    : reason === 'none' ? `Dieses Gerät hat keinen Schlüssel (${detail}).`
    : reason === 'weak-passphrase' ? `Das Passwort für den Geräteschlüssel ist zu kurz (mindestens ${detail} Zeichen).`
    : reason === 'wrong-passphrase' ? `Der Geräteschlüssel lässt sich mit diesem Passwort nicht öffnen (${detail}).`
    : reason === 'bad-file' ? `Die Datei ist kein öffentlicher Geräte-Datensatz: ${detail}`
    : `Die Datei des Geräteschlüssels ist beschädigt: ${detail}`,
  caseZipIgnored: 'Hinweis: --bundle zip gilt nicht beim Erfassen in eine Akte; die Akte legt jeden Beleg als eigenes Objekt ab.',
  caseMigrated: (from, to, members, events) => `Akte umgezogen: ${from} → ${to} (${members} Beleg(e), ${events} Ereignis(se), Ablage nach OCFL 1.1). Die alte Akte bleibt unverändert liegen; löschen Sie sie selbst, wenn die neue geprüft ist (case check).`,
  custodyDeviceSigned: (n, id, fp) => `        Verwahrkette: ${n} Zeile(n) von Gerät ${id} signiert (Fingerabdruck ${fp}). Ohne das Geräte-Register einer Akte ist das nur die Angabe des Geräts selbst; vergleichen Sie den Fingerabdruck.`,
  deviceNotRegistered: 'Hinweis: Dieses Gerät steht nicht im Geräte-Register der Akte. Seine Signaturen sind gültig, aber die Schlüsselinhaber haben es noch nicht eingetragen (case device … add).',
  deviceLocked: 'Dieses Gerät hat einen Schlüssel, und jedes Ereignis wird damit signiert. Bitte das Passwort angeben: --device-passphrase keychain:<Name> oder env:<VARIABLE> (oder PRINT_TO_PDF_DEVICE_PASSPHRASE). Nur wenn ausdrücklich ohne Gerät geschrieben werden soll: --no-device.',
  caseDevices: (registered, revoked, signed) => `Geräte: ${registered} eingetragen${revoked > 0 ? `, davon ${revoked} gesperrt` : ''}; ${signed} Zeilen mit gültiger Geräte-Signatur.`,
  caseDeviceUnregistered: (id, fp) => `HINWEIS Gerät ${id} (${fp}) hat signiert, steht aber nicht im Geräte-Register der Akte.`,
  caseDeviceProblem: (text) => `FEHLER  Geräte: ${deDeviceFinding(text)}`,
  caseChainNotContinued: (capture, kind) =>
    kind === 'none'
      ? `Hinweis: ${capture} hat keine Verwahrkette (ältere Version). In der Akte steht nur die Aufnahme.`
      : `Achtung: Die Verwahrkette von ${capture} ist beschädigt. Sie wurde nicht fortgesetzt; case check meldet den Beleg.`,
  custodyCaseFailed: (detail, maybeSaved, why) => `Achtung: Das Ereignis steht in der Verwahrkette, aber das Akten-Protokoll wurde ${maybeSaved ? 'vielleicht ' : ''}nicht ergänzt (${why === undefined ? '' : { unreadable: 'nicht lesbar: ', 'newer-steps': 'neuere Schritte vorhanden: ' }[why]}${detail}). Wiederholen Sie den Befehl nicht. Prüfen Sie die Akte mit case check.`,
  receiptRefused: (file) => `Die Quittung wird nicht geschrieben: Die Datei gibt es schon, oder sie läge im Beleg- bzw. Akten-Ordner (${file}). Es wurde nichts angehängt.`,
  custodyLate: (valid, invalid) => `        Nachgeholte Zeitstempel: ${valid} passend${invalid === 0 ? '' : `, ${invalid} UNPASSEND`} (belegen nur, dass die Zeile spätestens dann bestand)`,
  custodyInfo: (events, stamped, last) =>
    `        Verwahrkette: ${events} Ereignis(se), unversehrt; ${stamped} mit eigenem Zeitstempel${last === undefined ? '' : `, letzter vom ${last}`}`,
  custodyStamped: (seq, time, sha) => `Zeitstempel für Ereignis ${seq}: ${time}. Quittung für die Gegenseite: Prüfsumme ${sha}`,
  custodyStampFailed: (seq) => `Achtung: Ereignis ${seq} steht in der Kette, hat aber keinen Zeitstempel bekommen (Zeitstempelstelle nicht erreichbar).`,
  stampSummaryInconsistent: (detail) => `timestamp-report.md passt nicht zu den geprüften Zeitstempeln (${detail}). Die Datei ist eine Zusammenfassung und nicht vom Zeitstempel gedeckt – maßgeblich sind manifest.json und die .tsr-Dateien.`,
  privateInfo: (state) =>
    ({
      matches: '        Interne Aufzeichnung: passt zum Hash im Manifest',
      differs: '        Interne Aufzeichnung: passt NICHT zum Hash im Manifest',
      'not-present': '        Interne Aufzeichnung: im Manifest versiegelt, Datei liegt nicht vor (kein Fehler)',
    })[state],
  validating: (n, pdfa) => `Prüfe ${n} Beleg-Ordner${pdfa ? ' (mit PDF/A-Prüfung, das dauert je PDF etwa 15 Sekunden)' : ''} …`,
  folderOk: (id, n, at) => `OK      ${id} – ${n} Dateien unverändert${at === undefined ? ', kein Zeitstempel (nur gegen das Manifest geprüft)' : `, Zeitstempel gültig (${at})`}`,
  folderBad: (id) => `FEHLER  ${id}`,
  folderDetail: (kind, detail) => `        ${{ missing: 'fehlt', changed: 'verändert', unlisted: 'nicht im Manifest', stamp: 'Zeitstempel ungültig', pdfa: 'PDF/A nicht bestätigt', 'pdfa-error': 'PDF/A-Prüfung abgebrochen (kein Urteil über die Datei)', manifest: 'Manifest unlesbar', custody: 'Verwahrkette beschädigt' }[kind]}: ${detail}`,
  validateSummary: (ok, bad) => `Fertig: ${ok} in Ordnung, ${bad} mit Fehlern.`,
  noFolders: (path) => `Keine Beleg-Ordner (…__ptp) gefunden in: ${path}`,
  waczSkipped: (n) => `      Hinweis: ${n} Antworten nicht im Web-Archiv (zu groß oder ohne Inhalt)`,
  articleMissing: (reason) => `      Kein Artikeltext erkannt${reason === '' ? '' : ` (${reason})`}; Seitendaten sind im JSON`,
};

const en: CliMessages = {
  usage: [
    'Usage: print-to-pdf [options] <link-list.txt>',
    '       print-to-pdf [options] -          (read the list from standard input)',
    '       print-to-pdf index [folder]       (rebuild index.jsonl)',
    '       print-to-pdf validate <folder>    (check capture folders again)',
    '       print-to-pdf custody <capture> --action <kind> [--to <target>] [--actor <name> [--role <role>]] [--note <text>]',
    '                        [--location <place>] [--event <n>] [--result-file <file> | --result-capture <capture>] [--receipt <file>]',
    '                                         (add an event to the chain of custody; "received" answers a hand-over)',
    '       print-to-pdf custody <capture> --list          (show the chain as a table)',
    '       print-to-pdf custody <capture> --stamp-missing (add missing time-stamps)',
    '       print-to-pdf device init|show|export <file> --device-passphrase keychain:<name>  (device key)',
    '       print-to-pdf wacz-key <file>     (make a new key for signing WACZ files)',
    '       print-to-pdf case init <case> [--title <title>] [--recipient … | --passphrase … | --shares …] [--signing-passphrase <ref>]',
    '                        (open a new case file; with a key, encrypted from the start; --signing-passphrase only for unencrypted cases)',
    '       print-to-pdf case add <case> <capture folder …> [--private-record]  (take captures in as a copy; private record only with the option)',
    '       print-to-pdf case remove <case> <capture> --note <why>  (record a removal)',
    '       print-to-pdf case note <case> --note <text>             (note in the case log)',
    '       print-to-pdf case hand-over <case> --to <recipient> [--location <place>]  (record a hand-over of the case)',
    '       print-to-pdf case receive <case> [--event <n>] [--location <place>]  (record receiving the case; --event = number of the hand-over)',
    '       print-to-pdf case role <case> --actor <name> --role <role> [--revoke]  (assign or take back a role)',
    '       print-to-pdf case device <case> add <device file> --confirm <fingerprint> [--device-kind <kind,…>] [--label <name>] [--to <owner>]',
    '       print-to-pdf case device <case> revoke <device id> [--reason lost|retired|compromised|other]',
    '                        (device register; unencrypted cases with --signing-passphrase, encrypted ones with their key)',
    '       print-to-pdf case check <case>                          (check the whole case)',
    '       print-to-pdf case migrate <old case> <new folder> [--signing-passphrase <ref>]  (move an older case into OCFL storage; passphrase only for signed cases)',
    '       print-to-pdf case prove <case> <capture> [--event <n>] > proof.json',
    '       print-to-pdf case verify-proof <proof.json> [<capture folder>]',
    '       print-to-pdf case keygen <file>                         (new post-quantum key)',
    '       print-to-pdf case encrypt <case> <target> --recipient <recipient|file> [--passphrase <ref>]',
    '                        [--case-fingerprint <fingerprint>] [--despite-device-findings]',
    '                        [--shares <k> --holder <recipient> … --variant A|B]',
    '       print-to-pdf case reseal <encrypted case> --passphrase <ref> | --share <file> …',
    '                        (also seal captures added later to the case key)',
    '       print-to-pdf case rekey <encrypted case> <target> (keys to open) --recipient … | --new-passphrase …',
    '                        (encrypt anew; also from format 1 to 2)',
    '       print-to-pdf case sign <encrypted case> (key)        (sign the public state; fingerprint)',
    '       print-to-pdf case sign <case> --signing-passphrase <ref>  (unencrypted case: make the signing key or sign the state)',
    '       print-to-pdf case destroy <encrypted case> --confirm <identifier> [--share <file> … | --key-file …] [--note <reason>]',
    '                        (delete for good by destroying the keys; the reason stays readable without a key)',
    '       print-to-pdf case open <encrypted case> <target> --identity <ref> | --passphrase <ref>',
    '                        | --share <file> … | --age-identity <file> [--location <place>]  (the opening is recorded in the case)',
    '       print-to-pdf case selectors <case> [list | add <value …> | remove <value …>]',
    '                        (terms and identifiers whose hits are marked)',
    '       print-to-pdf case report <case> [--out <file.pdf>]   (case report as PDF/A)',
    '       print-to-pdf search "<term>" [--case <case> | <folder …>] [--limit <n>]',
    '                        (full-text search in text, titles and identifiers)',
    '',
    'Saves every address in the list in its own evidence folder',
    '(date_time_name__ptp) with PDF/A-2, JSON file, PDF/A-3 and manifest.json.',
    'One address per line. Empty lines and lines starting with # are skipped.',
    '',
    'Options:',
    '  --timeout <seconds>   Time limit per page (default: 60)',
    '  --lang <de|en>        Language for output and PDF (default: from LANG)',
    '  --profile <level>     protection level: standard, elevated, high-risk;',
    '                        also via PRINT_TO_PDF_PROFILE (default: standard)',
    '  --case <case>         save straight into a case file (instead of --out); each',
    '                        capture is recorded in the case log; with search: search this case',
    '  --limit <n>           search: show at most n hits (1–1000, default 50)',
    '  --allow-synced-folder save into a cloud folder (iCloud, OneDrive …) even',
    '                        where the level refuses it',
    '  --case-fingerprint <fingerprint>  fingerprint of the case (received on another',
    '                        channel; stored on the device when capturing); with case encrypt',
    '                        the fingerprint of the unencrypted, signed case',
    '  --replace-pin         replace the stored fingerprint with the one given (e.g. after rekey)',
    '  --add-signing-key     case sign: give a case from 0.19 to 0.21 a signing key',
    '  --force-unsigned      case destroy: in an emergency destroy even without a valid signature',
    '  --despite-device-findings  case encrypt: encrypt despite device findings;',
    '                        their number is then shown in the seal',
    '  --out, -o <folder>    Output folder (default: ~/Downloads;',
    '                        also set by the variable PRINT_TO_PDF_OUT)',
    '  --no-adblock          Do not filter out adverts (page as delivered)',
    '  --tlp <level>         TLP label: clear, green, amber, amber+strict, red',
    '                        (default: clear)',
    '  --topic <scheme:code> topic (can be repeated), e.g. gitoc-oci:human-trafficking,',
    '                        ptp-topic:drones, mitre-attack:T1566, disarm:T0085,',
    '                        x-own-list:code',
    '  --tag <word>          free tag (can be repeated)',
    '  --rating <value>      your own Admiralty Code rating, e.g. B2',
    '                        (default: F6 = not assessed)',
    '  --pdfa-check <how>    check PDF/A with veraPDF: auto, local, docker, podman, off',
    '                        (default: auto = whatever is installed)',
    '  --time-server <which> time source for the retrieval time: de (PTB, default),',
    '                        at, se, nl or the name of an NTS server',
    '  --no-time-sync        do not ask a time source, use the computer clock only',
    '  --no-timestamp        do not get a time-stamp (RFC 3161) for manifest.json',
    '  --tsa <address>       your own time-stamp authority (default: DigiCert, then Sectigo)',
    '  --timestamp-all       get time-stamps from all authorities, not only the first',
    '                        (with --tsa: your own plus DigiCert and Sectigo;',
    '                        switch off with --no-timestamp-all)',
    '  --tsa-qualified       your own authority is qualified (eIDAS)',
    '  --tsa-auth <kind>     log in to your own authority: basic, bearer or p12',
    '                        (https:// only)',
    '  --tsa-secret <place>  where the password, token or P12 password is kept:',
    '                        keychain:<name> (macOS keychain),',
    '                        wincred:<name> (Windows Credential Manager),',
    '                        secret-service:<name> (Linux) or env:<VARIABLE>',
    '  --tsa-user <name>     user name for basic (keychain: taken from the entry)',
    '  --tsa-cert <file>     certificate file (.p12) for p12',
    '  --no-trusted-list     do not check your own authority against the EU trusted list',
    '  --collector <pseudonym> person capturing (pseudonym only; also PRINT_TO_PDF_COLLECTOR)',
    '  --role <role>           part played: investigator, examiner, custodian or recipient (in the chain of custody and the case)',
    '  --device-passphrase <ref>  passphrase of the device key (keychain:<name> or env:<VARIABLE>; also PRINT_TO_PDF_DEVICE_PASSPHRASE); every new line is signed with it',
    '  --no-device             write without a device signature on purpose (when a device key exists)',
    '  --persona <text>      virtual identity used, e.g. "research account"',
    '  --private-record      sealed private record next to the folder',
    '                        (computer, user, network; only a hash in the manifest)',
    '  --collector-name, --collector-ip  real name and own IP, only with --private-record',
    '  --no-network-evidence no network facts (server IP, redirects, headers,',
    '                        TLS certificates, DNS query)',
    '  --no-tdm-check        do not fetch tdmrep.json and robots.txt of the server',
    '                        (reservation of text and data mining; header and meta',
    '                        are still read)',
    '  --proxy socks5://HOST:PORT  send every request through this SOCKS5 proxy, e.g.',
    '                        Tor (127.0.0.1:9050, Tor Browser: 9150). The proxy',
    '                        looks up names. No capture without the proxy. Also',
    '                        PRINT_TO_PDF_PROXY. Time sync is then off.',
    '  --direct-time-sync    with --proxy: still ask the time server directly (it',
    '                        then sees your IP, but not the page)',
    '  --no-article          no text version (Markdown), no page facts',
    '  --no-mhtml            no MHTML file',
    '  --no-screenshot       no screenshot of the whole page',
    '  --no-wacz             no web archive (WACZ)',
    '  --wacz-key <ref>      sign the WACZ; key from keychain:, secret-service:,',
    '                        wincred: or env: (make one with: print-to-pdf wacz-key)',
    '  --bundle <form>       folder (default) or zip: each capture as one ZIP file',
    '  --json                for programs: one JSON line per event on standard',
    '                        output; messages go to standard error',
    '  --chrome <path>       Path to Chrome (default: installed Google Chrome)',
    '  --help                Show this help',
    '  --version             Show the version',
    '',
    'Note: No sign-in and no cookies. Cookie banners or paywalls may appear',
    'in the PDF. Use the Chrome extension for those pages.',
  ].join('\n'),
  noInput: 'Please name a link list. Help: print-to-pdf --help',
  cannotRead: (file, reason) => `Cannot read the file "${file}": ${reason}`,
  noUrls: 'The list has no valid address (http or https).',
  cannotCreateFolder: (folder, reason) => `Cannot create the folder "${folder}": ${reason}`,
  skippedLine: (line, text) => `Skipped line ${line} (not an http or https address): ${text}`,
  badTimeout: 'The time limit must be a number of seconds between 5 and 600.',
  chromeMissing: (reason) => `Could not start Chrome: ${reason}\nTip: give the path with --chrome.`,
  saving: (i, n, url) => `[${i}/${n}] ${url}`,
  saved: (file) => `      saved: ${file}`,
  failed: (reason) => `      ERROR: ${reason}`,
  summary: (ok, failed, folder) => `Done: ${ok} saved, ${failed} failed. Folder: ${folder}`,
  failedHeading: 'Failed:',
  timedOut: (s) => `Time limit of ${s} seconds exceeded`,
  httpError: (status) => `The server answered with status ${status}`,
  filtersLoading: 'Ad filter: loading lists (at most once a week) …',
  filtersReady: (at) => `Ad filter: on (lists from ${at})`,
  filtersStale: (at) => `Ad filter: on, but lists are old (from ${at}); update failed`,
  filtersUnavailable: (reason) => `Ad filter: not available (${reason}). Saving without filter.`,
  filtersOff: 'Ad filter: off',
  blockedCount: (n) => `      Adverts/trackers blocked: ${n}`,
  badTlp: 'Unknown TLP label. Allowed: clear, green, amber, amber+strict, red.',
  badRating: 'Unknown rating. Allowed: a letter A–F and a number 1–6, e.g. B2.',
  indexRebuilt: (n, folder) => `index.jsonl rebuilt: ${n} captures in ${folder}`,
  incompleteFolder: (name) => `Incomplete (no manifest.json or JSON file): ${name}`,
  badCheck: 'Unknown value for --pdfa-check. Allowed: auto, local, docker, podman, off.',
  checkReady: (label) => `PDF/A check: on (${label})`,
  checkMissing:
    'PDF/A check: not available. Files are written as PDF/A-2u but not checked. ' +
    'How to set up the check: see docs/guide.md, section PDF/A.',
  checkOff: 'PDF/A check: off',
  checkResult: (pdf, pdfa3) => `      PDF/A checked: ${pdf}, extra copy ${pdfa3}`,
  checkAborted: '      Note: the PDF/A check stopped (for example not enough memory). The file is saved and marked "not checked".',
  checkFailed: '      Warning: the PDF/A check failed. The file is saved but not confirmed as PDF/A.',
  badTimeServer: 'Unknown time source. Allowed: de, at, se, nl or a server name like ptbtime1.ptb.de.',
  badTsa: 'The address of the time-stamp authority must start with http:// or https://.',
  badTsaAuth:
    'Log-in to the time-stamp authority: --tsa-auth needs --tsa with https:// and --tsa-secret ' +
    '(keychain:<name>, wincred:<name>, secret-service:<name> or env:<VARIABLE>). basic needs --tsa-user ' +
    '(except with keychain and wincred), p12 needs --tsa-cert. Never type the password itself on the command line.',
  secretRead: (ref) => `Log-in for the time-stamp authority read from ${ref}`,
  stampQualified: (level, detail) =>
    ({
      'verified-by-trusted-list': `      Qualified: confirmed by the EU trusted list (${detail})`,
      'stated-by-authority': `      Qualified: only according to the authority, not confirmed by the EU trusted list${detail === '' ? '' : ` (${detail})`}`,
      'stated-by-user': `      Qualified: only according to you (--tsa-qualified), not confirmed${detail === '' ? '' : ` (${detail})`}`,
      no: `      Not qualified${detail === '' ? '' : ` (${detail})`}`,
    })[level],
  trustedListOff: 'EU trusted list: off (your own time-stamp authority is not checked)',
  referencesHeader: 'Built-in reference data (as of · last checked):',
  referenceLine: (name, asOf, checkedAt) => `  ${name}: ${asOf ?? '–'} · ${checkedAt}`,
  referencesOverdue: (names) => `Warning: this built-in reference data has not been checked for a long time: ${names.join('; ')}. Please update print-to-pdf (new version).`,
  networkSaved: (n) => {
    const last = n.hops[n.hops.length - 1];
    const parts = [
      n.via === undefined ? `server ${last?.remoteAddress ?? 'unknown'}` : 'through proxy (server IP not known)',
      n.hops.length > 1 ? `${n.hops.length - 1} redirect(s)` : 'no redirect',
      n.tls === undefined ? 'no TLS' : `${n.tls.protocol}, ${n.tls.certificates.length} certificate(s)`,
      n.dns === undefined ? (n.via === undefined ? 'no DNS' : 'no own DNS query') : n.dns.serverAddressListed === false ? 'DNS names another address' : 'DNS matches',
    ];
    return `      Network facts: ${parts.join(', ')}${n.redactions > 0 ? ` (${n.redactions} values blacked out)` : ''}`;
  },
  tdmInfo: (t) => {
    const where = [...new Set(t.findings.map((f) => f.source))].join(', ');
    return {
      reserved: `      Text and data mining: RESERVED (${where}). Check the rights before the content is analysed automatically.`,
      'not-reserved': `      Text and data mining: expressly not reserved (${where}).`,
      'none-found': '      Text and data mining: no machine-readable reservation found. This does not mean that it is allowed.',
      unknown: '      Text and data mining: not checked.',
    }[t.status];
  },
  secretProblem: (reason, ref) =>
    ({
      'not-found': `No log-in data found at ${ref}. Please create the entry or check the name.`,
      unsupported: `${ref} does not exist on this system. Please use env:<VARIABLE>.`,
      failed: `The log-in data at ${ref} could not be read or is not valid.`,
      'bad-user': `basic needs a valid user name (--tsa-user or the account of keychain entry ${ref}); a colon is not allowed.`,
      'bad-cert': `The certificate file ${ref} could not be opened: it is missing, too large, or the password does not fit.`,
    })[reason],
  clockSynced: (method, server, ms) =>
    `Time: ${server} (${method === 'nts' ? 'NTS, protected' : 'NTP, not protected'}), computer clock is off by ${seconds(ms, false)}`,
  clockSystem: (reason) => `Time: no time source reached, using the computer clock (${reason})`,
  clockOff: 'Time: computer clock only (--no-time-sync)',
  stampOk: (authority, time) => `      Time-stamp: ${authority}, ${time}`,
  stampFailed: (reasons) => `      Warning: no time-stamp received (${reasons}). The capture is saved anyway.`,
  stampOff: 'Time-stamp: off',
  chromeSandbox:
    'Chrome/Chromium could not start its sandbox. This often happens in Docker containers, because their security profile blocks ' +
    'the Linux features it needs. Fix: start the container with a suitable seccomp profile (see the guide). The sandbox is not switched off.',
  pageChanged: 'The page changed its address while it was being saved. Not saved, so that address and content are sure to match.',
  stampGap: (n) => `      Warning: time-stamp and retrieval time are ${n} minutes apart. One of the clocks is wrong – please check.`,
  articleOff: 'Text version: off',
  articleUnavailable: (reason) => `Text version: not available (${reason}). Saving without text version.`,
  articleSaved: (n) => `      Text version (Markdown) saved, ${n} identifiers found`,
  extrasSaved: (roles, bytes) => `      Also saved: ${extraList(roles, 'en')} (${megabytes(bytes, false)})`,
  captureNote: (note) =>
    note.kind === 'address-redacted'
      ? '      Note: The page address contained your IP address. It was blacked out in the capture (REDACTED-IP).'
      : note.kind === 'bot-check'
      ? '      WARNING: The page shows a bot check (for example a CAPTCHA or "Just a moment…") instead of its content. The capture only shows this check page. Please save it with the browser extension.'
      : note.kind === 'screenshot-cut'
      ? `      Note: screenshot cut after ${note.heightPx} pixels (very long page)`
      : `      Note: ${note.kind === 'mhtml-failed' ? 'MHTML' : 'screenshot'} not possible (${note.detail})`,
  waczEmpty: '      Note: web archive empty, nothing was recorded',
  badBundle: 'Unknown value for --bundle. Allowed: folder, zip.',
  badTopic:
    'Unknown topic. Form: scheme:code. Schemes: gitoc-oci (criminal markets of the Global Organized Crime Index), ' +
    'ptp-topic (e.g. drones, hybrid-warfare, fraud, disinformation, ransomware), mitre-attack (e.g. T1566), disarm (e.g. T0085) ' +
    'or an own list x-<name>:<code>. All codes: guide, section "Topics and tags".',
  badTag: 'A tag has 1 to 64 characters: letters, digits, spaces and . _ -',
  badCollector:
    'Collector details: --collector and --persona at most 100 characters without control characters. --role only with one of these roles: investigator, examiner, custodian, recipient. --collector-name and --collector-ip (a valid IP) only together with --private-record.',
  syncedFolder: (service, where, refused) =>
    refused
      ? `The output folder is kept in step by ${service} (${where}). Captures would be copied to outside servers. This protection level does not save there. Please choose another folder, or knowingly add --allow-synced-folder.`
      : `Note: the output folder is kept in step by ${service} (${where}). Every capture is copied to its servers too.`,
  spotlightAdvice: 'Note: Spotlight adds the captures to its search index. An output folder whose name ends in ".noindex" (for example Evidence.noindex) is left out.',
  caseDestroyed: (dir, count) =>
    `Case ${dir} destroyed: ${count} key file(s) overwritten and removed. Nobody can open the data any more – not with the passphrase, key shares or personal keys. Note: copies of the case or backups (for example Time Machine) still hold the keys; please delete them there too. The seal stays and records the destruction.`,
  sealDestroyed: (at, stamped, members) =>
    `OK      Case destroyed by destroying its keys on ${at}${stamped === undefined ? '' : ` (time-stamp ${stamped})`}. Seal intact; it held ${members} capture(s), which can no longer be read.`,
  destroyStamped: (time) => `      Destruction time-stamped at ${time}`,
  destroyStampFailed: '      Destruction recorded and signed, but without a time-stamp (none received).',
  destroyUnfinished: 'The destruction did not finish (or keys came back, for example from a backup). Running "case destroy" with the same confirmation finishes it.',
  caseResealed: (dir, count) =>
    count === 0 ? `Case ${dir}: every file already opens with the case key; nothing to do.` : `Case ${dir}: ${count} file(s) now also sealed to the case key. The case key now opens everything purely symmetrically.`,
  caseRekeyed: (from, to, members, mayDelete) => `Case encrypted anew into ${to} (${members} capture(s)). ${mayDelete ? `The old case in ${from} is left as it is; delete it once the new one is checked.` : `Keep the old case in ${from}.`}`,
  plainShareWritten: (file) => `Key share (plain, only you can read it) in ${file}. Please pass it on outside any computer (paper, stick), then delete the file.`,
  caseKeyFilesWritten: (file, pub, kind) =>
    [`New key (${kind}) saved in ${file} (only you can read it).`, 'Please keep it in a safe place (for example an encrypted stick) – the file is too large for some keychains.', `Public recipient to pass on (for --recipient): ${pub}`].join('\n'),
  keyProblem: (reason, detail) =>
    ({
      'no-mceliece': `The libmceliece program was not found (${detail}). Please install libmceliece and, if needed, set PRINT_TO_PDF_MCELIECE_DIR to its bin folder (see the guide).`,
      'mceliece-failed': `libmceliece reports an error: ${detail}`,
      'bad-key': `This key or recipient is not accepted (only post-quantum age, Classic McEliece 6960119 or both): ${detail}`,
      'no-way': `There is no way to open ${detail} – please give recipients, a passphrase or key shares.`,
    })[reason],
  highRiskNeedsCase: 'Protection level high-risk: captures are saved only straight into an encrypted case file. Please create one (case init <case> --recipient …) and save with --case <case>.',
  diskEncryption: (state) =>
    state === 'off'
      ? 'Protection level high-risk: the disk is not encrypted (FileVault off). Captures are briefly plain text while they are made, and that cannot be wiped safely on SSDs. Please switch on FileVault first.'
      : 'Note: whether the disk is encrypted cannot be checked on this system. Please make sure yourself (BitLocker, LUKS), as captures are briefly plain text while they are made.',
  workLeft: (folder) => `The case's working folder still holds captures that could not be encrypted: ${folder}. Please check and then delete them.`,
  caseFingerprint: (fp) => `Fingerprint of the case: ${fp}\n      Pass it on another channel (paper, phone) to every device that captures into this case: --case-fingerprint ${fp}`,
  signatureValid: (fp, seq, captures, source) => `OK      Signed up to seal line ${seq}${captures > 0 ? `; after that ${captures} capture(s) without a key (check and confirm them with "case sign")` : ''}. Fingerprint ${fp} – ${source === 'given' ? 'matches the one given.' : source === 'pinned' ? 'matches the one confirmed on this device.' : source === 'first-contact' ? 'matches the one stored at first contact (never confirmed on another channel).' : 'not compared: please compare it with the fingerprint you got on another channel (--case-fingerprint).'}`,
  signatureNone: (before, oldFormat) => oldFormat ? 'Note: this case is not signed. Its format (version 0.18) has no signature. It cannot be told whether someone exchanged the case. Compare its content with a trusted copy first. Then use "case rekey": it moves the case into the new format and signs what is in it now.' : before ? 'Note: this case is not signed (made before version 0.22; a newer case is never unsigned). It cannot be told whether someone exchanged the case. Compare its content with a trusted copy first, and check the recipient list. Then use "case sign --add-signing-key" with the case key: it signs what is in the case now.' : 'Note: this case has no signature. It cannot be told whether it ever had one. Please check the fingerprint (--case-fingerprint) or compare the case with a trusted copy.',
  signatureProblem: (code, detail) => `ERROR   ${SIGNATURE_EN[code] ?? code}${detail === undefined ? '' : ` (${detail})`}`,
  caseReplacedAt: 'This device has seen another case in this folder before (for example another stick at the same place, or the case was replaced). Please give the fingerprint you got on another channel: --case-fingerprint …',
  replacePinNeedsFingerprint: '--replace-pin needs the new fingerprint you got on another channel: --case-fingerprint …',
  signedRecipients: (names) => `      The signature covers these recipients – please check that they are yours: ${names}`,
  pinFileDamaged: (file) => `Warning: the file with the stored fingerprints is damaged or locked: ${file}. Please check it; until then nothing is captured into encrypted cases.`,
  confirmedCapture: (id, at, stamped) => `        confirmed: capture ${id}, captured ${at}${stamped ? ', with time-stamp' : ' – WITHOUT time-stamp'}`,
  lockLeft: (file) => `Note: this lock file could not be deleted: ${file}. This does not change the result of this run. While the file is there, the tool may say that another run is at work. Usually a later run removes it. If not, delete the file yourself once no other run is at work.`,
  caseNotRemembered: (kind) => kind === 'rolled-back' ? 'ERROR   The case does not continue the state this device saw last: it was rolled back or replaced. Perhaps an older version was put back. Or this is the old case that stayed after "case migrate": then please use the new case.' : 'ERROR   This device remembers another fingerprint for this case. Please compare the fingerprint with the key holder on another channel.',
  caseKeyMissing: 'WARNING This device knows the case as signed, but it has no signing key. Either someone removed the key, or this is a working copy made with "case open". For a working copy, the encrypted case is what counts.',
  casePinsUnreadable: (file) => `WARNING The file with the remembered states is damaged or cannot be read: ${file}. So it was not checked whether the case was rolled back.`,
  encryptPinNotStored: (file, why) => `WARNING The encrypted case is done, but this device could not remember the state of the unencrypted case (${file}: ${why}). So it may not notice if someone puts back an older version of it.`,
  casePinNotStored: (file, why) => `WARNING The line is in the case, signed, but this device could not remember the new state (${file}: ${why}). It will not notice if someone puts back a version from before this line. Please fix the cause and run "case sign".`,
  caseStateToCompare: (seq, at, registered, revoked) => `NOTE    This device has not remembered a state of this case yet and cannot tell an older version. Please compare: the last line is event ${seq} of ${at}; registered devices: ${registered.length === 0 ? 'none' : registered.join(', ')}; revoked devices: ${revoked.length === 0 ? 'none' : revoked.join(', ')}.`,
  pinNotStored: (file, why) => `Note: the capture is in the case, but this device could not store its last state (${file}: ${why}). The roll-back check starts from the earlier state.`,
  pendingFinished: (o, signed) => o === 'finished' ? `Note: a step that was cut short (for example reseal) ${signed ? 'was signed and ' : ''}has now been finished.` : 'Note: a journal of a step that was cut short did not fit the case and was dropped; nothing in the case was changed.',
  stepReplaced: (files) => `Replaced while finishing: ${files.join(', ')}. This file was missing or differed from the seal. If you cannot explain this, take it seriously.`,
  stepUnconfirmed: 'The fingerprint shown by `case check` is not confirmed yet. Run `case sign` with your passphrase or shares, and note only the fingerprint that command shows.',
  stepWaiting: ({ wait, kind, staged, unreadable }, caseState) => {
    const whole = caseState === 'whole';
    const keyFirst = 'The case is whole. But finish this step first, before you capture anything or run `case reseal` or `case destroy`. Otherwise the case reports a removed signing key and accepts nothing more until someone with the passphrase or the shares runs `case sign --add-signing-key` again. After `case destroy` that is no longer possible.';
    if (whole && wait.why === 'locked') return `Another run is working on the case right now. ${kind === 'signing-key' ? keyFirst : 'The case is whole.'}`;
    if (wait.why === 'not-json') return 'The journal `seal.pending.json` is not readable JSON. In a synced folder, wait until syncing is done. Then run `case check`. Please do not move the file.';
    if (wait.why === 'not-a-file') return `Under the name \`seal.pending.json\` there is no file but a folder, a link or something else.${whole ? ' Please move exactly this entry out of the case, then run `case check`.' : ' Please leave it there and find out first why the case is not intact.'}`;
    const state = !whole
      ? ` Until then the case accepts nothing new.${caseState === 'keyGone' && kind === 'signing-key' ? ' A capture or another step was probably added after adding the signing key was cut short. In that case, someone with the passphrase or the shares runs `case sign --add-signing-key` again. If the command refuses, take the message seriously.' : ''}`
      : kind === 'resealed'
        ? ' It blocks nothing.'
        : kind === 'signing-key'
          ? ` ${keyFirst}`
          : '';
    const again = whole && wait.why === 'files' && kind !== undefined ? ` If the file will not come back, run \`${kind === 'resealed' ? 'case reseal' : 'case sign --add-signing-key'}\` again.` : '';
    return `The journal \`seal.pending.json\` belongs to a step that cannot be finished right now (reason: ${stepWhyEn(wait)}).${state}${again}${unreadable === true ? ' Please delete nothing.' : ''}${staged.length === 0 ? '' : ` It names these files, please do not delete them: ${staged.join(', ')}.`} Check free space and permissions; copy a read-only drive first. In a synced folder, wait until syncing is done. Then run \`case check\`. Until then, do not put back a backup. If \`case check\` still reports a change after that, take it seriously.`;
  },
  checkPreliminary: 'Another run is working on the case. This result is preliminary; please check again later. A lock left behind expires after 15 minutes at the latest.',
  destroyUnsigned: (why) => `Warning: emergency destruction without a signature (${SIGNATURE_EN[why] ?? why}). Later nobody can tell it apart from a forged destruction.`,
  openReplacedWarning: 'Warning: this device saw another case or a later state in this folder. The case was opened and fully checked anyway – please compare with the fingerprint and your last state.',
  rekeyNewFingerprint: '      The new case has a new fingerprint. Devices that know the old case need it: --case-fingerprint <new> --replace-pin.',
  openSignatureWarning: (code) => `Warning: ${SIGNATURE_EN[code] ?? code} The contents were fully checked, but the public part may have been changed. Please compare with --case-fingerprint.`,
  caseSigned: (fp, newKey, confirmed) => `Case signed${newKey ? ' (new signing key)' : ''}${confirmed > 0 ? `; ${confirmed} capture(s) without a key opened, checked and confirmed (list below)` : ''}.\n      Fingerprint: ${fp}${newKey ? '\n      Pass it on another channel to every device that captures into this case.' : ''}`,
  fingerprintConflict: 'The fingerprint given does not match the one this device stored for the case. Nothing was captured. Please find out which one is right.',
  caseRolledBack: 'The case does not continue the state this device saw last: it was rolled back or replaced. Nothing was captured.',
  caseUnsignedRefused: 'The level high-risk captures only into signed cases. Please sign the case with a key first ("case sign") and pass its fingerprint.',
  caseUnsigned: 'Note: this case is not signed. Whoever has write access could redirect captures to their own keys. Please run "case sign" with a key.',
  caseNeedsFingerprint: 'The level high-risk captures only when the fingerprint of the case is confirmed on this device. Please give the fingerprint you got from the person who made the case (do not copy it from output of this tool): --case-fingerprint … Nothing was captured.',
  casePinnedFirst: (fp) => `First capture into this case on this device: fingerprint ${fp} stored but NOT compared. Please compare it with the one you got on another channel, then pass --case-fingerprint.`,
  casePinned: (fp) => `Fingerprint confirmed (${fp}); stored on this device.`,
  caseMismatch: CASE_MISMATCH.en,
  sharesTogether: (k) => `Warning: one folder holds ${k} or more key shares – together they open the case. Please hand them out right away (for example one per stick) and delete them here. Deleted files can stay in backups and snapshots.`,
  caseRecipientPq: 'Note: the Classic McEliece programs are missing. Captures added to this case without a key are therefore protected only by the lattice-based method (ML-KEM) until "case reseal".',
  plainLeftovers: (folders) => `Warning: unencrypted working folders from an earlier run that was cut short are still there: ${folders}. Please check and delete them.`,
  unlistedFiles: (names) => `Note: the seal does not cover these files; they are ignored when opening (left by a run that was cut short, or added from outside): ${names}`,
  caseEncrypted: (target, members, files, shares) =>
    `Encrypted case in ${target}: ${members} capture(s), ${files} encrypted file(s)${shares === undefined ? '' : `, key shares ${shares}`}. The plain case is left unchanged; delete it yourself when it is no longer needed.`,
  caseOpenedPlain: (target, members) => `Case opened into ${target}: ${members} capture(s), complete and unchanged. This folder is plain text – please use it only in a protected place.`,
  sealOk: (members, events, root, stamped) => `OK      Encrypted case complete and unchanged (checked without a key): ${members} capture(s), ${events} event(s), ${stamped} time-stamped. Root ${root}`,
  caseKeyWritten: (file, recipient) =>
    [`New key (post-quantum) saved in ${file} (only you can read it).`, 'Please move it into your keychain or a password store, then delete the file.', 'Recipient to share (for --recipient):', recipient].join('\n'),
  cryptProblem: (reason, detail) =>
    ({
      'bad-recipient': `This recipient is not accepted (only post-quantum keys age1pq1… or age1tagpq1…): ${detail}…`,
      'weak-passphrase': `The passphrase is too short (at least ${detail} characters, for example six random words).`,
      'no-key': `A key is missing – or variant B allows no personal keys: ${detail}`,
      'wrong-key': `This key does not open the case: ${detail}`,
      'bad-share': `The key shares do not fit (too few, repeated, from another case or changed): ${detail}`,
      'not-encrypted': `This is not an encrypted case: ${detail}`,
      exists: `The target folder is not empty: ${detail}`,
      broken: `The case is not intact: ${detail}`,
      'age-program': `The age program (with plugin) could not decrypt: ${detail}`,
      destroyed: `This case was destroyed on ${detail} by destroying its keys. It can no longer be opened or changed.`,
      'not-confirmed': `Destroying is final. Please repeat the case identifier to confirm: --confirm ${detail}`,
      'old-format': `This needs a case in the new format. Please run "case rekey" first: ${detail}`,
      'needs-shares': `This case has key shares. Destroying it needs ${detail} of them (--share).`,
      'not-anchored': detail.startsWith(NO_SIGNING_KEY) ? 'This case has no signing key. Compare its content with a trusted copy first. Then add a key with "case sign --add-signing-key" and the case key: it signs what is in the case now.' : `The signing key of the case cannot be trusted (${detail}). Please give the fingerprint you got on another channel: --case-fingerprint …`,
      'register-unconfirmed': `The case has no signing key, but device register lines (event ${detail}) that no signature of the case confirms. Anyone with write access could have put them there. Nothing was encrypted. Please compare the case with a trusted copy. If it came from an encrypted case, encrypt that one again with "case rekey".`,
      'register-working-copy': `This is an opened working copy with device register lines (event ${detail}). Only the encrypted case it came from can confirm them. Nothing was encrypted. Encrypt the encrypted case again with "case rekey"; changes made in the working copy do not go along.`,
      'register-not-anchored': `The case is signed and has a device register, but this device does not know its fingerprint as verified: ${detail}. The key could be someone else's. Nothing was encrypted. Please compare the fingerprint over a safe channel (for example by phone) and then give it: --case-fingerprint …`,
      'temp-folder': `The folder for temporary files is full or cannot be written: ${detail}. Nothing was encrypted. Please free some space there (up to twice the size of the case) or choose another private folder with the variable TMPDIR (Windows: TEMP).`,
      'shares-inside': `Key shares must not lie in the case, or you pass them on with it: ${detail}. Nothing was made. Please choose a folder outside the case for --shares-out. If it is outside already, make it yourself first and start again.`,
      'shares-folder': `The folder for key shares cannot be used: ${detail}. Either it is not a folder, or it cannot be told where it really is. Please give another folder for --shares-out, by its usual path.`,
      'target-inside': `The new case must not lie in the old one: ${detail}. Whoever deletes or destroys the old one later would lose the new one with it. Nothing was made. Please choose a folder outside of it, by its usual path.`,
      'original-changed': `Something changed in the original while it was being rekeyed: ${detail}. No new case was made. Please look at it and then start again, so nothing is missing.`,
      'changed-meanwhile': 'The case changed while it was being checked. Nothing was encrypted. Please try again.',
      'device-findings': `The case has device findings and is therefore not encrypted (inside the encrypted case they could only be seen with a key): ${detail}. If they cannot be fixed (e.g. lines a stolen device signed after its revocation), encrypt with --despite-device-findings: their number is then shown in the seal.`,
      'pin-store': `The file with the stored fingerprints is damaged: ${detail}. Please check or delete it (then every case counts as a first contact again).`,
      'signing-key-swapped': `The signing key in case.json does not match the encrypted key of the case. Someone swapped it. Nothing was signed.`,
      'state-changed': `The public part of the case was changed (${detail}), compared with what the encrypted signing key records. Nothing was signed.`,
      signature: `${SIGNATURE_EN[detail] ?? detail} Nothing was changed.`,
      'step-waiting': `The step is not finished yet (reason: ${stepWhyEn(detail)}). Please delete nothing, not even \`seal.pending.json\`. Make sure there is free space and that you can write there, then run \`case check\`. It finishes the step if possible. If no step is left open after that and nothing has changed, run the command again.`,
      locked: `Another run is changing the case right now (lock file ${detail} in the case folder). Please try again in a moment. If no other run is active any more, the next run takes over the lock: at once if it comes from this computer and a process that has ended, otherwise after 15 minutes at the latest.`,
      'work-left': `The case still holds unencrypted working folders from failed captures: ${detail}. Please look at them and remove them (or capture again) first; otherwise they would stay readable after the destruction.`,
    })[reason],
  badSearch: 'For search: first the search term (in quotes if it has spaces), then optionally folders or --case <case>. --limit is a number from 1 to 1000.',
  badProxy: 'Proxy not valid. Please give it like this: --proxy socks5://127.0.0.1:9050 (SOCKS5 only, with port, without user name and password). --direct-time-sync only works together with --proxy and without --no-time-sync.',
  proxyReady: (proxy) => `Network path: every request goes through the proxy ${proxy} (the proxy looks up names)`,
  proxyMissing: (proxy, reason) => `The proxy ${proxy} does not answer: ${reason}\nNothing was fetched. Is Tor running? (Tor: port 9050, Tor Browser: port 9150)`,
  clockOffProxy: 'Time: computer clock only. Time servers use UDP, which cannot pass the proxy. The time-stamp goes through the proxy and confirms the time. Please check the computer clock. (Exception: --direct-time-sync)',
  clockDirect: 'Warning: the time server is asked directly (--direct-time-sync). It sees your IP at the time of the capture, but not the page.',
  directPathRisk: 'Warning: direct network path. Pages, time servers and time-stamp authorities see your IP. For high risk: --proxy socks5://127.0.0.1:9050 (Tor).',
  badCase: 'For case: keygen, init, add, remove, note, hand-over, receive, role, device, check, prove, verify-proof, encrypt, open, reseal, rekey, sign, destroy, selectors, report or migrate, then the case (or the proof file). add, remove and prove also need the capture; selectors add and remove at least one value. hand-over needs --to; role needs --actor and --role (--revoke only with role). device needs add <file> or revoke <device id>; --device-kind (capture, case-keeping, custody-store, review) and --label only with device add, --reason (lost, retired, compromised, other) only with device revoke. --to only with hand-over and device add, --location only with hand-over, receive and open. --signing-passphrase only with init, sign, device and migrate. --despite-device-findings only with encrypt. --event is a number from 1, only with prove and receive. --role only with one of these roles: investigator, examiner, custodian, recipient. Not --case and --out together.',
  caseDone: (action, seq, members, root) =>
    `Case: ${CASE_ACTIONS.en[action] ?? action} (event ${seq}, ${members} capture(s), root ${root.slice(0, 16)}…)`,
  caseOpened: (dir, id) => `New case ${id} in ${dir}`,
  casePrivateRecordInPlainCase: 'Warning: the case is not encrypted. The private record (--private-record) then lies inside the case and is passed on with it. Encrypt the case (case encrypt) before you pass it on.',
  casePrivateRecordLeft: (capture) => `Note: the private record of ${capture} was not taken into the case. An unencrypted case is passed on as it is. To take it along anyway, add --private-record. It stays next to the capture.`,
  caseStamped: (seq, time) => `      Event ${seq} time-stamped at ${time}`,
  caseStampFailed: (seq) => `      Event ${seq}: no time-stamp received. The event is recorded anyway.`,
  caseProblem: (reason, detail, entry) =>
    ({
      'not-a-case': `This is not a case (case.json missing or unreadable): ${detail}`,
      exists: `The folder is not empty. A new case needs an empty or new folder: ${detail}`,
      broken: detail === LOG_MISSING ? en.caseLogMissing : detail === LOG_MISSING_KEY ? `${en.caseLogMissing} ${enSignatureFinding(KEY_WITHOUT_EVENT)}` : detail.startsWith(SIGNATURE_WRONG) ? `The case signature is not right; nothing is written: ${findingsIn(detail.slice(SIGNATURE_WRONG.length), enSignatureFinding)}` : `The case log is damaged; nothing is added: ${detail}`,
      'bad-capture': `Not a valid capture folder (or it fails the check): ${detail}`,
      'not-found': `This capture is not in the case: ${detail}`,
      duplicate: `This capture is already in the case: ${detail}`,
      'no-handover': `There is no open hand-over of the case that this "received" event can answer${detail === '' ? '' : ` (${detail})`}.`,
      'which-handover': `Several hand-overs are open (event ${detail}). Use --event to say which one you receive.`,
      'bad-device': `Device not possible: ${detail}`,
      incomplete: `This folder is marked as unfinished (.incomplete): another run is writing there, or a run was ended hard or could not be taken back. It does not count as a case. If nothing runs there any more, delete the .incomplete marker and what the tool put there (or the whole folder if it was only for this), or use a new folder: ${detail}`,
      'storage-findings': `The case's storage holds files that belong to no line, or files this tool does not write there. While it does, the case takes nothing more, so such a file can never look like part of a later line. The case stays readable and can be checked; case check shows each file and its kind. To go on, use a new case (case init) with a note that points to this one. Files: ${detail}`,
      'move-failed': `The move or opening failed (for example no permission to write, or the disk is full). What the tool had put into the target was taken back: ${detail}`,
      'work-changed': `While the tool was running, another program changed something in its working folder: ${detail}. The case was not put in place. The working folder was deleted with everything in it, key shares too. Please start again.`,
      'foreign-left': `The move or opening failed. The tool took back what is surely its own. For these entries that is not sure (made by someone else, changed since, or not readable), so they stay where they are: ${detail}. Contents of the case from this run may be there; with case open they are decrypted. The marker .incomplete stays, and every command refuses the folder until you clean it up.`,
      unmarked: `The move or opening failed, and taking back did not fully work. Attention: the marker .incomplete is missing and could not be made again: ${detail}. Contents of the case from this run may be there; with case open they are decrypted. Other commands may not see that the folder is unfinished. Do not use it as a case, and clean it up.`,
      'marker-unknown': `The move or opening failed, and taking back did not fully work. Attention: it could not be checked whether the marker .incomplete is there: ${detail}. Contents of the case from this run may be there; with case open they are decrypted. If it is missing, other commands do not see that the folder is unfinished. Do not use it as a case, and clean it up.`,
      'key-share': `The capture folder holds at least one key share of a case (or a file that looks like one). The capture was therefore not added, because nothing can be deleted from the storage again. Take the file out, keep it in a separate place, and run the command again: ${detail}`,
      'key-share-move': `A capture holds at least one key share of a case (or a file that looks like one). Nothing was moved, because nothing can be deleted from the new storage again. Take the file out, keep it in a separate place, and run the command again: ${detail}`,
      'special-file': `The case holds a link or a special file: ${detail}. Its content lies elsewhere and cannot be checked safely. Nothing was encrypted. Please remove it or put the real file in its place.`,
      'step-damaged': `A step is only partly saved in the case, or it was changed. It cannot be completed. Restore the case from a backup. Put the damaged case folder aside first, and do not copy the backup over it. Affected: ${stepDamage(detail, 'en')}`,
      unreadable: `Part of the case cannot be read. Check the read permission and the drive, then run the command again: ${detail}`,
      'newer-steps': `The storage holds newer version folders that its index (inventory.json) does not name yet. A sync or a copy may not be finished. Wait until it is finished, or copy the case again in full. If that does not help, delete nothing and compare the case with another copy. An older backup may lack the newer events. Affected: ${detail}`,
      'foreign-entry': `${CASE_MISMATCH.en} Found: ${detail}`,
      'not-real': NOT_REAL.en(detail),
      'move-encrypted': `This case is encrypted. It does not need to be moved. Nothing was moved: ${detail}`,
      'sign-first': `The signing key of the case is not finished, or it was removed. Your command was not carried out. ${SIGN_FIRST.en}`,
      'moved-already': `This case is already in the new storage. There is no need to move it: ${detail}`,
      'maybe-saved': `An error occurred while saving (${detail}). ${maybeSaved(entry, 'en')}`,
      'not-passed': `The case does not pass its check. Nothing was moved. case check shows what is wrong: ${detail}`,
      'not-intact': `The case is not intact (case check failed); nothing was encrypted: ${findingsIn(detail, enSignatureFinding)}`,
      encrypted: `This case is encrypted. This step works only in an opened copy (case open) or, where provided, with the case's key: ${detail}`,
      legacy: `This case still has the older folder layout. It can be checked but no longer extended. Please move it to the new layout first: print-to-pdf case migrate ${detail} <new folder>`,
      'confirm-device': `Please confirm the device's fingerprint with --confirm. Compare it another way first (read it out, on paper): ${detail}`,
    })[reason],
  plainSignProblem: (reason, detail) =>
    ({
      'weak-passphrase': `The signing passphrase is too short (at least ${detail} characters).`,
      'wrong-passphrase': `The case's signing key cannot be opened with this passphrase. The passphrase is wrong or the file is damaged: ${detail}`,
      'no-key': `This case has no signing key. Make one with: print-to-pdf case sign <case> --signing-passphrase keychain:<name> (${detail})`,
      'needs-passphrase': `This case is signed. To move it, please give the passphrase of its signing key: --signing-passphrase keychain:<name> or env:<VARIABLE> (${detail})`,
      'has-key': `This case already has a signing key: ${detail}`,
      damaged: `The case's signing key is damaged or does not belong to the case: ${detail}`,
      'cut-short': `This case has a key file but no signature. Either signatures were removed, or making the key was cut short. Do not sign it before you have compared it with a trusted copy. Only if the case was surely never signed: put the file aside and run case sign again: ${detail}`,
      'key-field-removed': `The case has signatures, but case.json names no signing key. The key was probably removed. Nothing was signed. Please compare the case with a trusted copy: ${keyRemoved(detail, 'en')}`,
      'finish-later': `The signing key is not finished yet. Please delete nothing, not even casekey/signing.age. Run case sign again with the same passphrase; it finishes the key: ${detail}`,
      'init-cut-short': `Making the case was cut short. It has no event yet. Please make the case anew in a new folder: ${detail}`,
      'init-key-left': en.signStopped('left', 'case', detail),
    })[reason],
  plainSigned: (fp, seq, created) => `${created ? 'Signing key made. ' : ''}State of the case up to event ${seq} signed.\n        Fingerprint of the case: ${fp}\n        Pass the fingerprint on another way (paper, phone).`,
  caseDeviceAdded: (seq, fp) => `Device registered (event ${seq}, signed). Fingerprint: ${fp}`,
  caseDeviceRevoked: (seq, id) => `Device ${id} revoked (event ${seq}, signed). What it signs afterwards does not count; earlier work only with a time-stamp before the revocation.`,
  caseDeviceNeedsPassphrase: 'For an unencrypted case, case device needs the case signing key: --signing-passphrase keychain:<name>. For an encrypted case, give the keys as for case sign (--passphrase, --identity, --share …).',
  caseOpenRecorded: (action, seq) => `The opening is now in the log of the encrypted case (event ${seq}: ${action}, signed).`,
  caseOpenNoCopy: (target) => `But the open copy could not be made (reason below): ${target}`,
  caseOpenStoppedNoCopy: (target) => `Stopped. The open copy was not made: ${target}`,
  caseStopIncomplete: (target) => `Stopped. Taking back did not fully work; the marker .incomplete stays, and every command refuses the folder until you clean it up: ${target}. Contents of the case from this run may be there; with case open they are decrypted.`,
  caseStopUnmarked: (target, left) => `Stopped. Taking back did not fully work. Attention: the marker .incomplete is missing and could not be made again: ${target}${left.length > 0 ? ` (${left.join(', ')})` : ''}. Contents of the case from this run may be there; with case open they are decrypted. Other commands may not see that the folder is unfinished. Do not use it as a case, and clean it up.`,
  caseStopMarkerUnknown: (target, left) => `Stopped. Taking back did not fully work. Attention: it could not be checked whether the marker .incomplete is there: ${target}${left.length > 0 ? ` (${left.join(', ')})` : ''}. Contents of the case from this run may be there; with case open they are decrypted. If it is missing, other commands do not see that the folder is unfinished. Do not use it as a case, and clean it up.`,
  caseStorageMissing: (folder) => `The storage folder is missing: ${folder}`,
  caseStopLeft: (target, left) => `Stopped. For these entries in ${target} it is not sure that the tool made them (made by someone else, changed since, or not readable), so they stay where they are: ${left.join(', ')}. Contents of the case from this run may be there; with case open they are decrypted. The marker .incomplete stays, and every command refuses the folder until you clean it up.`,
  caseOpenMaybeRecorded: (source) => `Stopped. The opening may already be in the log of the encrypted case; no open copy was made. Check with: case check ${source}`,
  chainLeftoversSetAside: (files) => `Not taken into the case: time-stamps or signatures that belong to no line of the chain of custody (left by a run that was stopped). They stay where they are: ${files.join(', ')}`,
  caseOpenNotRecorded: (why, oldFormat) => oldFormat ? 'WARNING The opening is not in the case log. The format of the case (version 0.18) takes no entries. It cannot be told whether someone exchanged the case. Compare its content with a trusted copy first. Then use "case rekey": it moves the case into the new format and signs what is in it now.' : why.includes(NO_SIGNING_KEY) ? `WARNING The opening is not in the case log. ${en.cryptProblem('not-anchored', NO_SIGNING_KEY)}` : `WARNING The opening could not be written into the case log (${why}). The case was opened anyway. With the case passphrase, the shares or --case-fingerprint it is written.`,
  caseEventNotStamped: 'NOTE    This event of an encrypted case has no time-stamp of its own. The case signature protects it; the time-stamp of the next capture comes after it.',
  rekeyOldNotRecorded: 'NOTE    The old case is older or has no signing key, so the rekeying is not in its log. The new case records it.',
  rekeyOldNotWritable: (dir, code) => `NOTE    The original cannot be written to (${code}): ${dir}. The rekeying is not in its log. The new case is finished and records it.`,
  rekeyOldFailed: (dir, detail) => `NOTE    The note in the original failed (${detail}): ${dir}. The rekeying is not in its log. The new case is finished and records it.`,
  rekeyOriginalChanged: (dir, detail, fingerprint) => `WARNING Something changed in the old case while it was being rekeyed, or it could not be read afterwards: ${detail}. Something may be missing in the new case. Do not delete the old case: ${dir}. Please look at it.${fingerprint === undefined ? '' : ` Wait until no other program writes into it any more. If new captures were added, confirm them first with 'case sign'. Then rekey it again, into a new folder. Give the fingerprint of the old case with both commands: --case-fingerprint ${fingerprint}`}`,
  rekeyNotCompared: (dir) => `WARNING The old case was not compared once more after that. Something new may be in it that is missing in the new case. Do not delete the old case: ${dir}`,
  caseDoneStopped: ({ target, fingerprint, plainShares, rekeyed, withoutNote }) =>
    [
      `Stopped. The new case is finished and stays: ${target}. Its fingerprint: ${fingerprint}. This device may not have stored it yet; check the new case with --case-fingerprint${rekeyed ? ' and --replace-pin' : ''}.`,
      ...(plainShares.length === 0 ? [] : [`The key shares are here: ${plainShares.join(', ')}.`]),
      ...(withoutNote === undefined ? [] : [`The original has no note about the rekeying: ${withoutNote}`]),
    ].join(' '),
  encryptNotPlaced: (detail) => `The encrypted case could not be put in place (for example no permission to write, or the disk is full): ${detail}. Everything from this run was taken back, key shares too.`,
  plainTextLeft: (folder, why) => `WARNING A private temporary folder could not be deleted (${why}). Your case may be in it without encryption. Please delete it yourself: ${folder}`,
  pdfCopyLeft: (folder, why) => `WARNING A private temporary folder could not be deleted (${why}). An unencrypted copy of the PDF may be in it. Please delete it yourself: ${folder}`,
  encryptLeft: ({ target, left, beside, marker }, stopped) =>
    [
      `${stopped ? 'Stopped.' : 'The encrypted case could not be put in place.'} Taking back did not fully work.`,
      ...(left.length === 0 ? [] : [`For these entries in ${target} it is not sure that the tool made them, so they stay: ${left.join(', ')}.`]),
      ...(beside.length === 0 ? [] : [`Warning: these files may hold a key share in plain text. They were changed or moved since, or could not be deleted: ${beside.join(', ')}. Please look at them and delete them yourself.`]),
      marker === 'there'
        ? `The marker .incomplete stays, and the case commands refuse this folder: ${target}. Remove it yourself before you try again (or only the marker and what the tool put there), or use a new folder.`
        : `Warning: ${marker === 'missing' ? 'the marker .incomplete is missing and could not be made again' : 'it could not be checked whether the marker .incomplete is there'}: ${target}. Do not use this folder as a case, and clean it up yourself before you try again.`,
    ].join(' '),
  caseLogMissing: 'The case log is missing or empty. Every case has at least the event ‘opened’. Files were probably deleted or not fully copied. Restore the case from a backup.',
  caseBegun: (step, { signFirst, several }) => {
    const of = step.part === 'log' ? '' : ` This is about the capture with the identifier ${step.captureId}.`;
    if (step.part === 'capture') {
      if (step.empty !== undefined) return `NOTE    Wait one minute first. Adding a capture was interrupted before anything was saved. Run \`case add\` again with this capture only. If you no longer have it, you can delete this empty folder: ${step.empty}.${of}`;
      const from = step.stored === undefined ? '' : ` If you no longer have the capture folder, use the folder in the storage: ${step.stored}.`;
      if (several) return `NOTE    Wait one minute first. Several captures are saved, but they are not in the case log. The case log is probably older than the captures. Then restore the case from a backup, or events will be missing. Only if you are sure that adding was interrupted: run \`case add\` again with this capture only.${from}${of}`;
      return `NOTE    Wait one minute first. A capture is saved, but it is not in the case log. Either adding it was interrupted: then run \`case add\` again with this capture only.${from} Or the case log is older than the capture: then restore the case from a backup, or events will be missing.${of}`;
    }
    const next = signFirst ? 'What to do next is said at "Case signature".' : 'The next command that writes to the case log completes the step.';
    if (step.seq === undefined) return `NOTE    Wait one minute first. A step was interrupted while saving. ${next}${of}`;
    if (step.part === 'log') return `NOTE    Wait one minute first. A step was interrupted while saving. Event ${step.seq} (${kindOf(CASE_ACTIONS, 'en', step.action)}) is already saved. Do not run that command again, or the event will be in the log twice. ${next}`;
    return `NOTE    Wait one minute first. Line ${step.seq} of the chain of custody (${kindOf(CUSTODY_ACTIONS, 'en', step.action)}) is already saved. Do not run that command again.${of}`;
  },
  caseFilesLost: (captureId) => `The files of the capture with the identifier ${captureId} are missing in the storage. Restore the case from a backup.`,
  caseRestUnchecked: 'The rest of the case was not checked.',
  casePartlyChecked: (capture) => `${capture}: This capture was not checked completely.`,
  caseSignFirst: SIGN_FIRST.en,
  workFolderLeft: (folder, stored) => `NOTE    ${stored ? 'The step is saved, but a' : 'A'} working folder could not be deleted. Copies of captures may be in it. Delete it when no other command is running: ${folder}`,
  caseFinishedFirst: (step) => `An interrupted step was completed first: ${step.part === 'log' ? (step.seq === undefined ? 'case log' : `event ${step.seq} (${kindOf(CASE_ACTIONS, 'en', step.action)})`) : step.part === 'custody' && step.seq !== undefined ? `line ${step.seq} of the chain of custody (${kindOf(CUSTODY_ACTIONS, 'en', step.action)}), capture ${step.captureId}` : `capture ${step.captureId}`}.`,
  caseSigningKeyLinked: 'NOTE    `casekey` is a link to another folder. So the signing key is not in the case, and a copy of the case may lack it. Signing only works while the other folder can be reached. Delete nothing there.',
  caseSigningKeyFile: (state, unchanged) =>
    state === 'no-folder'
      ? 'NOTE    Something that is not a folder lies at `casekey`. No key file can be there, and the case cannot be signed. Put it aside. If the case had a signing key, restore `casekey/signing.age` from a backup.'
      : state === 'unreadable'
      ? `NOTE    ${unchanged ? 'The case is unchanged, but the' : 'The'} key file \`casekey/signing.age\` cannot be read. New signatures are not possible without it. Check the read permission, or restore the file from a backup.`
      : `NOTE    ${unchanged ? 'The case is unchanged, but the' : 'The'} signing key is missing or damaged. New signatures are not possible without it. Restore \`casekey/signing.age\` from a backup.`,
  caseKeyShares: (search) => [
    ...search.groups.map((g) => `WARNING This folder holds plain key shares of the encrypted case ${g.caseId} (key ${g.keySha256.slice(0, 8)}…): ${SHARE_COUNT.en(g)} Files: ${g.files.join(', ')}`),
    ...search.lookalikes.map((f) => `WARNING This file looks like a key share, but its details are not valid: ${f}`),
    ...(looseShareFiles(search).length === 0 ? [] : [`        Take these files out of the folder: ${looseShareFiles(search).join(', ')}. Keep the shares apart from each other.`]),
    ...(search.captures.length === 0 ? [] : [`        These captures in the case hold key shares: ${search.captures.join(', ')}. Delete nothing there, that damages the storage. Do not pass this case on.`]),
    ...rekeyLines(search, 'en'),
    ...(search.unsearched.length === 0 ? [] : [`NOTE    Not searched for key shares (cannot be read): ${search.unsearched.join(', ')}`]),
  ],
  openedKeyShares: (search) => [
    `WARNING Captures in the opened case hold plain key shares: ${search.captures.join(', ')}. Delete nothing there, that damages the storage. Do not pass the opened case on.`,
    ...search.groups.map((g) => `        Encrypted case ${g.caseId} (key ${g.keySha256.slice(0, 8)}…): ${SHARE_COUNT.en(g)} Files: ${g.files.join(', ')}. Move the encrypted case ${g.caseId} to new keys with case rekey.`),
    ...(search.lookalikes.length === 0 ? [] : [`        ${unknownCaseOpened.en(search.lookalikes)}`]),
    `       ${SHARES_REKEY.en}`,
  ].join('\n'),
  stateNotRemembered: (dir) => `WARNING The command worked, but this device did not remember the state of the case: case.json or seal.jsonl is missing or cannot be read (${dir}). Run case check. Otherwise the device may not notice if someone puts back an older version.`,
  signStopped: (what, making, dir) =>
    what === 'finish-later'
      ? en.plainSignProblem('finish-later', dir)
      : making === 'case'
        ? what === 'left'
          ? `Making the case was cut short. It has no event yet. The file casekey/signing.age could not be removed again. Nothing was signed with it. Please make the case anew in a new folder: ${dir}`
          : en.plainSignProblem('init-cut-short', dir)
        : what === 'taken-back'
          ? `Stopped. The case has no new signing key and is as it was before: ${dir}`
          : `Stopped. The new file casekey/signing.age could not be removed again. Nothing was signed with it. Put the file aside and run case sign again: ${dir}`,
  caseSignatures: (fp, upTo, after) => `Case signature: valid up to event ${upTo}${after > 0 ? `; after that ${after} event(s) without signature (confirm with case sign)` : ''}. Fingerprint ${fp}`,
  caseSignatureProblem: (text) => `ERROR   Case signature: ${enSignatureFinding(text)}`,
  storageFinding: (kind, file) => `${kind === 'strange' ? 'storage (OCFL), a file this tool does not write there' : 'storage (OCFL), a file that belongs to no line'}: ${file}`,
  signatureFinding: (text) => enSignatureFinding(text),
  caseCheckFailedHint: 'the case does not pass its check (see case check)',
  caseSignatureLeftovers: (n) => `NOTE    ${n} signature file(s) fit no line (for example left over from a stopped run) and are not taken into account.`,
  caseRegisterUnconfirmed: (seqs) => `NOTE    Device register (event ${seqs.join(', ')}) cannot be confirmed by a signature here: the case has no signing key of its own (for example an opened working copy). It is a statement only; the encrypted case is what counts.`,
  caseFingerprintMismatch: (expected, found) => `ERROR   The case fingerprint does not match: expected ${expected}, found ${found}.`,
  caseCheckOk: (members, events, root, stamped) => `OK      Case complete and unchanged: ${members} capture(s), ${events} event(s), ${stamped} time-stamped. Root ${root}`,
  caseCheckBad: 'ERROR   The case is not complete or not unchanged:',
  caseCheckDetail: (kind, detail) =>
    `        ${{ missing: 'missing (no removal recorded):', unlisted: 'not in the log (never taken in):', changed: 'changed since it was taken in:', invalid: 'fails the capture check:', stamps: 'invalid time-stamps:', log: 'log:', custody: 'chain of custody does not match the state in the case log (cut back or rewritten):', storage: 'storage (OCFL):', strange: 'storage (OCFL), a file this tool does not write there:', orphan: 'storage (OCFL), a file that belongs to no line:' }[kind]} ${detail}`,
  proofOk: (id, size, time, manifest) =>
    `OK      Capture ${id} belongs to the case (one of ${size})${time === undefined ? ', without time-stamp' : `, time-stamped at ${time}`}${manifest === undefined ? '' : manifest === 'matches' ? '; the capture folder matches' : ''}.`,
  proofBad: (problem, detail) =>
    `ERROR   The proof does not hold: ${
      {
        format: 'not a valid proof file',
        'event-changed': 'the case event in the proof was changed',
        'event-mismatch': 'event and proof do not match',
        path: 'the audit path does not lead to the root',
        stamp: `invalid time-stamp${detail === undefined ? '' : ` (${detail})`}`,
        folder: 'the capture folder is not the one named in the proof',
      }[problem ?? 'format']
    }`,
  badProfile: 'Unknown protection level. Use standard, elevated or high-risk.',
  profileInfo: (level, planned) => {
    const name = { standard: 'standard', elevated: 'elevated', 'high-risk': 'high-risk' }[level];
    const what: Record<PlannedProtection, string> = {
      'encrypted-case': 'automatic encryption of the case file (today by hand: case encrypt)',
      'capture-into-case': 'capture straight into the encrypted case file',
      'neutral-names': 'neutral folder and file names',
      'refuse-synced-folders': 'refusing cloud folders',
      'no-outside-traces': 'no traces outside the case file',
      'hardware-token': 'key on a hardware token',
      'encrypted-private-record': 'encrypted private record',
    };
    if (planned.length === 0) return `Protection level: ${name}`;
    return [
      `Protection level: ${name}`,
      `WARNING: this level calls for protection the tool does NOT offer yet: ${planned.map((p) => what[p]).join(', ')}.`,
      'Captures are saved without encryption and with readable names. Please protect the output folder yourself (for example an encrypted container) and read the security notes in the guide.',
    ].join('\n');
  },
  badWaczKey: '--wacz-key needs a reference such as keychain:name or env:VARIABLE (not the key itself). For wacz-key: give a file that does not exist yet.',
  waczKeyWritten: (file, pub, sha) =>
    [
      `New key saved in ${file} (only you can read it).`,
      'Please move it into your keychain or a password store now, then delete the file.',
      `Public key (to publish): ${pub}`,
      `SHA-256 of the public key: ${sha}`,
    ].join('\n'),
  waczKeyProblem: (reason) => `The key for signing the WACZ cannot be used: ${reason}. Nothing is saved.`,
  waczSigned: (sha) => `      WACZ signed (key ${sha.slice(0, 16)}…)`,
  stampsExtra: (names, failed) => `      More time-stamps: ${names.length === 0 ? 'none' : names.join(', ')}${failed.length === 0 ? '' : `; not received: ${failed.join(', ')}`}`,
  waczSignatureLine: (file, status, detail) => `        ${file}: signature ${status === 'valid' ? `valid (key ${detail})` : `INVALID (${detail})`}`,
  waczKeyRead: (ref) => `Key for signing the WACZ read from ${ref}`,
  extraStampLine: (file, status, detail) => `        ${file}: extra time-stamp ${status === 'valid' ? 'valid' : 'INVALID'} (${detail})`,
  badAction: 'For custody: --action with one of these kinds: validated, exported, handed-over (with --to), received, copied, redacted-copy, deleted, note – or --list or --stamp-missing. --role only with one of these roles: investigator, examiner, custodian, recipient. Free values at most 200 characters; --event is an event number.',
  custodyAdded: (seq, action, file) => `Chain of custody: event ${seq} (${action}) added to ${file}`,
  custodyProblem: (reason, detail) =>
    ({
      'no-chain': `No chain of custody found (${detail}). Captures before version 0.11 have none; adding a "captured" line now would be untrue.`,
      broken: `The chain of custody is damaged (${detail}). Nothing is added.`,
      'no-manifest': 'manifest.json is missing in the capture.',
      'no-handover': `There is no open hand-over that this "received" event can answer${detail === '' ? '' : ` (${detail})`}. "received" needs a hand-over first (--action handed-over --to …).`,
      'which-handover': `Several hand-overs are open (event ${detail}). Use --event to say which one you receive.`,
      'bad-result': `The result cannot be read (not a file or not a capture): ${detail}`,
    })[reason],
  custodyCaseHead: (seq) => `        Case: event ${seq} records the new state of the chain.`,
  receiptWritten: (file) => `Receipt written: ${file} (line, checksums and time-stamps for the other side)`,
  custodyListHeader: (file) => `Chain of custody ${file}\n  No.  Time                       Event          Who                  Details  (time-stamps)`,
  custodyListRow: (seq, at, action, who, detail, stamps) => `  ${String(seq).padStart(3)}  ${at.padEnd(25)}  ${action.padEnd(13)}  ${(who === '' ? '–' : who).padEnd(19)}  ${detail}${stamps === 0 ? '  (none)' : `  (${stamps})`}`,
  custodyOpen: (seqs) => `        Open hand-over(s) not yet received: event ${seqs.join(', ')}`,
  custodyUnlinked: (seqs) => `        "received" not linked to a hand-over (older version): event ${seqs.join(', ')}`,
  custodyExtraInvalid: (count) => `        Warning: ${count} extra time-stamp(s) in the chain of custody do not fit their line.`,
  caseExtraInvalid: (count) => `        Warning: ${count} extra time-stamp(s) in the case log do not fit their event.`,
  caseChainStampsInvalid: (count) =>
    count === 1
      ? '        Warning: 1 extra or later time-stamp in the chains of custody does not fit its line.'
      : `        Warning: ${count} extra or later time-stamps in the chains of custody do not fit their line.`,
  sealDeviceFindings: (count) => `WARNING This case had ${count} device ${count === 1 ? 'finding' : 'findings'} when it was encrypted. case check of the opened case shows which.`,
  caseAddEncrypted: 'This case is encrypted. Finished captures cannot be copied into it. Capture new ones with --case <case> when saving, or open the case (case open), run case add there and encrypt it again.',
  stampMissingDone: (stamped, failed) =>
    `${stamped.length === 0 ? 'No time-stamp was added for an event.' : `Time-stamps added for event ${stamped.join(', ')}. These stamps only show that the line existed by now – not when the event happened.`}${failed.length === 0 ? '' : ` Not received for event ${failed.join(', ')}.`}`,
  caseOpenHandovers: (seqs) => `        Open hand-over(s) of the case not yet received: event ${seqs.join(', ')}`,
  caseRoleHint: (captureId, seq, kind, actor, role) => {
    const where = captureId === undefined ? `case log, event ${seq}` : `chain of custody of ${captureId}, event ${seq}`;
    return kind === 'no-actor' ? `NOTE    ${where}: no person named, although the case assigns roles.` : `NOTE    ${where}: ${actor} acts as ${role}; this role was not assigned at the time.`;
  },
  caseRolesNote: '        Roles are recorded and checked, but not enforced. Notes show where the assignment was not kept.',
  badDevice: 'For device: init, show or export <file>. The passphrase only as a reference: --device-passphrase keychain:<name> or env:<VARIABLE> (or in PRINT_TO_PDF_DEVICE_PASSPHRASE). Not --no-device together with --device-passphrase.',
  deviceCreated: (id, fp, folder) => `Device key made.\n        Device:       ${id}\n        Fingerprint:  ${fp}\n        Folder:       ${folder}\n        From now on every event is signed with this device (about 2.5 s per event). Give the fingerprint to the key holders another way, so they can register the device in the case.`,
  deviceShown: (id, fp, file) => `Device:       ${id}\nFingerprint:  ${fp}\nPublic file:  ${file}`,
  deviceNone: (folder) => `This device has no key yet (${folder}). Make one with: print-to-pdf device init --device-passphrase keychain:<name>`,
  deviceExported: (file, fp) => `Public device record written: ${file}\n        Fingerprint: ${fp}`,
  deviceProblem: (reason, detail) =>
    reason === 'exists' ? `This device already has a key (${detail}). It is never replaced.`
    : reason === 'none' ? `This device has no key (${detail}).`
    : reason === 'weak-passphrase' ? `The passphrase for the device key is too short (at least ${detail} characters).`
    : reason === 'wrong-passphrase' ? `The device key cannot be opened with this passphrase (${detail}).`
    : reason === 'bad-file' ? `The file is not a public device record: ${detail}`
    : `The file of the device key is damaged: ${detail}`,
  caseZipIgnored: 'Note: --bundle zip does not apply when capturing into a case; the case keeps each capture as its own object.',
  caseMigrated: (from, to, members, events) => `Case moved: ${from} → ${to} (${members} capture(s), ${events} event(s), stored after OCFL 1.1). The old case stays unchanged; remove it yourself once the new one is checked (case check).`,
  custodyDeviceSigned: (n, id, fp) => `        Chain of custody: ${n} line(s) signed by device ${id} (fingerprint ${fp}). Without the device register of a case this is only what the device says about itself; compare the fingerprint.`,
  deviceNotRegistered: 'Note: this device is not in the case\'s device register. Its signatures are valid, but the key holders have not registered it yet (case device … add).',
  deviceLocked: 'This device has a key, and every event is signed with it. Please give the passphrase: --device-passphrase keychain:<name> or env:<VARIABLE> (or PRINT_TO_PDF_DEVICE_PASSPHRASE). Only to write on purpose without the device: --no-device.',
  caseDevices: (registered, revoked, signed) => `Devices: ${registered} registered${revoked > 0 ? `, ${revoked} of them revoked` : ''}; ${signed} lines with a valid device signature.`,
  caseDeviceUnregistered: (id, fp) => `NOTE    Device ${id} (${fp}) signed lines but is not in the case's device register.`,
  caseDeviceProblem: (text) => `ERROR   Devices: ${text}`,
  caseChainNotContinued: (capture, kind) =>
    kind === 'none'
      ? `Note: ${capture} has no chain of custody (older version). The case records only that it was taken in.`
      : `Warning: the chain of custody of ${capture} is damaged. It was not continued; case check reports the capture.`,
  custodyCaseFailed: (detail, maybeSaved, why) => `Warning: the event is in the chain of custody, but the case log ${maybeSaved ? 'may not have been' : 'was not'} updated (${why === undefined ? '' : { unreadable: 'cannot be read: ', 'newer-steps': 'newer steps are there: ' }[why]}${detail}). Do not run the command again. Check the case with case check.`,
  receiptRefused: (file) => `The receipt is not written: the file exists already, or it would lie in the capture or case folder (${file}). Nothing was added.`,
  custodyLate: (valid, invalid) => `        Time-stamps added later: ${valid} fitting${invalid === 0 ? '' : `, ${invalid} NOT FITTING`} (they only show the line existed by then)`,
  custodyInfo: (events, stamped, last) =>
    `        Chain of custody: ${events} event(s), intact; ${stamped} with a time-stamp of their own${last === undefined ? '' : `, the last one from ${last}`}`,
  custodyStamped: (seq, time, sha) => `Time-stamp for event ${seq}: ${time}. Receipt for the other side: checksum ${sha}`,
  custodyStampFailed: (seq) => `Warning: event ${seq} is in the chain but got no time-stamp (time-stamp authority not reachable).`,
  stampSummaryInconsistent: (detail) => `timestamp-report.md does not match the verified time-stamps (${detail}). The file is a summary and not covered by the time-stamp – manifest.json and the .tsr files are what counts.`,
  privateInfo: (state) =>
    ({
      matches: '        Private record: matches the hash in the manifest',
      differs: '        Private record: does NOT match the hash in the manifest',
      'not-present': '        Private record: sealed in the manifest, file not present (not an error)',
    })[state],
  validating: (n, pdfa) => `Checking ${n} capture folders${pdfa ? ' (with PDF/A check, about 15 seconds per PDF)' : ''} …`,
  folderOk: (id, n, at) => `OK      ${id} – ${n} files unchanged${at === undefined ? ', no time-stamp (checked against the manifest only)' : `, time-stamp valid (${at})`}`,
  folderBad: (id) => `ERROR   ${id}`,
  folderDetail: (kind, detail) => `        ${{ missing: 'missing', changed: 'changed', unlisted: 'not in manifest', stamp: 'time-stamp not valid', pdfa: 'PDF/A not confirmed', 'pdfa-error': 'PDF/A check stopped (no verdict on the file)', manifest: 'manifest unreadable', custody: 'chain of custody damaged' }[kind]}: ${detail}`,
  validateSummary: (ok, bad) => `Done: ${ok} fine, ${bad} with errors.`,
  noFolders: (path) => `No capture folders (…__ptp) found in: ${path}`,
  waczSkipped: (n) => `      Note: ${n} answers not in the web archive (too large or without content)`,
  articleMissing: (reason) => `      No article text found${reason === '' ? '' : ` (${reason})`}; page facts are in the JSON`,
};

/**
 * What: Returns the texts for a locale.
 * Why: Keeps the lookup in one place.
 * Security/quality: Unknown values fall back to German.
 */
export function cliMessages(locale: Locale): CliMessages {
  return locale === 'en' ? en : de;
}
