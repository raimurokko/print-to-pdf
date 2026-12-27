/**
 * What: Checks PDF/A conformance with veraPDF, the reference validator of
 *   the PDF Association: either a locally installed "verapdf" command or the
 *   official container image run through Docker or Podman.
 * Why: Only a validator can say whether a file really is PDF/A; the record
 *   must state what was confirmed, not what was intended. veraPDF needs
 *   Java; the container keeps Java off the user's computer.
 * Security/quality: The container image is pinned by its digest and is
 *   never downloaded by this tool (the user pulls it once, on purpose). The
 *   container runs without network, with a read-only file system, without
 *   extra privileges, as a non-root user and with memory and process limits;
 *   it sees only one temporary folder, read-only. Every run has a time limit.
 */
import { execFile } from 'node:child_process';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { onSignal, removeOnSignal, removePlain } from './cleanup.ts';

/** Official veraPDF command-line image, version 1.30.4, pinned by digest. */
export const VERAPDF_IMAGE = 'verapdf/cli@sha256:33c75662a7e35b4984b1debb67b6be92aaa7831137d3b78f555f67662f8e2733';
/** Version shown in records. */
const VERAPDF_LABEL = 'veraPDF 1.30.4';
/** Time limit for one validation. */
const RUN_TIMEOUT_MS = 180_000;

/** How veraPDF is reached, or "none". */
export type ValidatorKind = 'local' | 'docker' | 'podman' | 'none';

/** A ready validator. */
export interface Validator {
  readonly kind: ValidatorKind;
  /** Name and version for the record, e.g. "veraPDF 1.30.4 (docker)". */
  readonly label: string;
  /**
   * Checks `pdf` against `flavour` (e.g. "2a"): "pass", "fail", or "error"
   * if the validator itself could not finish (for example out of memory).
   */
  readonly check: (pdf: Uint8Array, flavour: string) => Promise<Verdict>;
}

/**
 * What: Runs a program and resolves with its standard output.
 * Why: Small promise wrapper with a time limit and an output cap.
 * Security/quality: Arguments are passed as a list, never through a shell,
 *   so file names cannot inject commands.
 */
function run(command: string, args: readonly string[], timeout = RUN_TIMEOUT_MS): Promise<{ code: number; stdout: string }> {
  return new Promise((resolve) => {
    execFile(command, [...args], { timeout, maxBuffer: 32 * 1024 * 1024, windowsHide: true }, (error, stdout) => {
      const code = error === null ? 0 : typeof (error as { code?: unknown }).code === 'number' ? (error as { code: number }).code : -1;
      resolve({ code, stdout: String(stdout) });
    });
  });
}

/**
 * What: Reads veraPDF's JSON report and tells whether every job passed.
 * Why: Exit codes differ between versions; the report is reliable. A
 *   validator that crashed (for example "Java heap space") has not judged
 *   the file; recording that as "not PDF/A" would put a false statement
 *   into the evidence.
 * Security/quality: Only an explicit "compliant: true" for every result is
 *   a pass and only an explicit "compliant: false" is a fail; anything else
 *   (no report, an exception, unreadable output) is "error".
 */
export function reportVerdict(json: string): Verdict {
  try {
    const report = (JSON.parse(json) as { report?: { jobs?: Array<{ validationResult?: unknown; taskException?: unknown }> } }).report;
    const jobs = report?.jobs ?? [];
    if (jobs.length === 0) return 'error';
    const flags: unknown[] = [];
    for (const job of jobs) {
      if (job.taskException !== undefined) return 'error';
      const results = Array.isArray(job.validationResult) ? job.validationResult : [job.validationResult];
      if (results.length === 0) return 'error';
      for (const r of results) flags.push((r as { compliant?: unknown } | undefined)?.compliant);
    }
    if (flags.every((f) => f === true)) return 'pass';
    return flags.every((f) => f === true || f === false) ? 'fail' : 'error';
  } catch {
    return 'error';
  }
}

/** Outcome of one validation. */
export type Verdict = 'pass' | 'fail' | 'error';

/**
 * Told once about a private folder that could not be removed, with the
 * reason. "stopped": on a stop signal; it must then write synchronously, as
 * the process ends right after.
 */
export type PdfStays = (folder: string, error: unknown, stopped: boolean) => void;

/**
 * What: Writes the PDF to a fresh private temporary folder, calls `inner`
 *   with that folder, and removes it afterwards, also on a stop signal.
 * Why: The validator (and the container) should see nothing but this file.
 * Security/quality: mkdtemp creates a folder only this user can read. The
 *   PDF may come from an encrypted case, so the folder is registered for
 *   removal before anything is written into it. If it stays, "stays" is told
 *   so, and the result, or the real reason of a failure, still counts.
 */
async function withTempPdf<T>(pdf: Uint8Array, stays: PdfStays, inner: (folder: string) => Promise<T>): Promise<T> {
  const folder = await mkdtemp(join(tmpdir(), 'ptp-verapdf-'));
  const forget = removeOnSignal(folder, (path, error) => stays(path, error, true));
  try {
    await writeFile(join(folder, 'input.pdf'), pdf, { mode: 0o644 });
    return await inner(folder);
  } finally {
    await removePlain(folder, forget, (path, error) => stays(path, error, false));
  }
}

/** Common veraPDF arguments: quiet log (logging slows it down a lot), JSON report. */
const VERAPDF_ARGS = ['--loglevel', '0', '--format', 'json'];

/**
 * What: Builds the container command for one check.
 * Why: Keeps all hardening options in one place.
 * Security/quality: See the module comment. The folder is mounted with
 *   "--mount", which is unambiguous for Windows paths with a drive letter
 *   ("C:\\…"), unlike the colon-separated "-v" form; a comma in the path is
 *   refused because it would end the mount option early.
 */
export function containerArgs(folder: string, flavour: string): string[] {
  if (folder.includes(',')) throw new Error('Temporary folder path must not contain a comma');
  return [
    'run', '--rm', '--network', 'none', '--read-only', '--tmpfs', '/tmp:rw,size=256m', '--cap-drop', 'ALL',
    // 2 GB for the container and 1.5 GB Java heap: large pages (15 MB PDFs)
    // ran out of memory with 1 GB.
    '--security-opt', 'no-new-privileges', '--memory', '2g', '--pids-limit', '256', '--env', 'JAVA_OPTS=-Xmx1536m',
    '--mount', `type=bind,source=${folder},target=/data,readonly`, VERAPDF_IMAGE, '--flavour', flavour, ...VERAPDF_ARGS, '/data/input.pdf',
  ];
}

/**
 * What: Puts the tool's own handlers for stop signals in place, with nothing
 *   to do yet.
 * Why: The browser library adds handlers of its own when a browser starts,
 *   and the one for Ctrl+C ends the process at once. Handlers run in the
 *   order they were added, so the tool's must be there before the browser.
 * Security/quality: Without this, Ctrl+C during a check would leave the
 *   unencrypted copy of the PDF behind. The browser still ends, because the
 *   library also stops it when the process exits.
 */
function handleSignalsFirst(): void {
  onSignal(() => undefined);
}

/**
 * What: Finds a usable validator: local "verapdf", then Docker, then Podman.
 * Why: People install things differently; all three are common on Linux,
 *   macOS and Windows.
 * Security/quality: For containers, only an image that is already present
 *   (with the exact digest) is used; nothing is downloaded. "stays" is
 *   required, so no caller can leave a copy of a PDF behind in silence. Call
 *   this before a browser is started (see handleSignalsFirst).
 */
export async function findValidator(preferred: ValidatorKind | 'auto', stays: PdfStays): Promise<Validator> {
  const order: ValidatorKind[] = preferred === 'auto' ? ['local', 'docker', 'podman'] : [preferred];
  for (const kind of order) {
    if (kind === 'none') break;
    if (kind === 'local') {
      if ((await run('verapdf', ['--version'], 20_000)).code !== 0) continue;
      handleSignalsFirst();
      return {
        kind,
        label: 'veraPDF (local)',
        check: (pdf, flavour) =>
          withTempPdf(pdf, stays, async (folder) =>
            reportVerdict((await run('verapdf', ['--flavour', flavour, ...VERAPDF_ARGS, join(folder, 'input.pdf')])).stdout),
          ),
      };
    }
    if ((await run(kind, ['image', 'inspect', VERAPDF_IMAGE], 20_000)).code !== 0) continue;
    handleSignalsFirst();
    return {
      kind,
      label: `${VERAPDF_LABEL} (${kind})`,
      check: (pdf, flavour) =>
        withTempPdf(pdf, stays, async (folder) => reportVerdict((await run(kind, containerArgs(folder, flavour))).stdout)),
    };
  }
  return { kind: 'none', label: '', check: () => Promise.resolve('error') };
}
