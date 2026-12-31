/**
 * What: Runs a copy of the report script in a small project of its own, with
 *   short time limits and commands that end, fail or hang as asked.
 * Why: What happens when a command runs into its limit shows only in a real
 *   run, and nobody can wait 90 minutes for that in a test.
 * Security/quality: Works only in new temporary folders, installs nothing
 *   and needs no network. Every process that could go on writes down its
 *   number, so the clean-up can end those and no others.
 */
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { gitEnv, gitIn, makeRepo } from './repo.ts';

/** The limits of the report script, in minutes. */
export interface Limits {
  readonly TEST_LIMIT_MINUTES: number;
  readonly COMMAND_LIMIT_MINUTES: number;
}

/** The commands of the report that the small project replaces. */
type Command = 'test' | 'typecheck' | 'sbom:check';

/**
 * What a command does: end well, end well after three seconds, fail, hang, or
 * hang together with a process of its own that ignores the request to end.
 */
type Behaviour = 'pass' | 'slow' | 'fail' | 'hang' | 'hold';

/** How the small project differs from a usual one. */
interface Setting {
  /** The folder is no git repository, so every call of git fails. */
  readonly withoutGit?: boolean;
  /** npm itself is ended by a signal in the tests; no behaviour applies. */
  readonly npmKilled?: boolean;
}

/** What is left after a run of the report script. */
export interface ReportRun {
  /** Exit code; null if the script had to be ended from outside. */
  readonly code: number | null;
  /** Time from the start of the script to its end, in milliseconds. */
  readonly duration: number;
  /** The report, or an empty text if none was written. */
  readonly report: string;
  /** All that the script printed. */
  readonly printed: string;
  /** Tells whether a command came to its own end. */
  readonly finished: (command: Command) => boolean;
  /** The number of the process that ignores the request to end, if it ran. */
  readonly holder: number | undefined;
  /** Tells whether a process of this run is still there. */
  readonly alive: (pid: number) => boolean;
}

/** Time the script gets on top of the shortened limit, for slow machines. */
const GRACE_MS = 60_000;

/**
 * What: The program behind all commands of the small project.
 * Why: One file with a mode for each behaviour is easier to follow than
 *   several files.
 * Security/quality: Hanging processes end by themselves after four minutes,
 *   should the clean-up never run. That is longer than any run may take, so
 *   it cannot make a hanging report look like one that ended in time.
 */
const PROGRAM = `
import { spawn } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
const [name, behaviour] = process.argv.slice(2);
const note = (kind, text) => writeFileSync(join(import.meta.dirname, kind + '-' + text), '');
if (behaviour === 'ignore') process.on('SIGTERM', () => {});
note('pid', process.pid);
if (behaviour === 'ignore') note('holder', process.pid);
if (behaviour === 'hold') spawn(process.execPath, [process.argv[1], name, 'ignore'], { stdio: 'inherit' });
const end = () => {
  if (name === 'test') console.log(behaviour === 'fail' ? '✖ broken on purpose\\nℹ tests 1\\nℹ pass 0\\nℹ fail 1' : 'ℹ tests 1\\nℹ pass 1\\nℹ fail 0');
  if (name === 'sbom') console.log('SBOM is up to date.');
  note('finished', name);
  process.exitCode = behaviour === 'fail' ? 1 : 0;
};
if (['hang', 'hold', 'ignore'].includes(behaviour)) setTimeout(() => {}, 240_000);
else setTimeout(end, behaviour === 'slow' ? 3_000 : 0);
`;

/**
 * What: Stands in for npm: prints good figures for the tests and then ends
 *   itself with a signal; every other command ends well.
 * Why: The real npm can turn a signal into an ordinary exit code, so the
 *   report script would not see a command without one.
 * Security/quality: Found first only by the script under test, through its
 *   own PATH. It starts nothing and ends at once.
 */
const KILLED_NPM = `#!/bin/sh
if [ "$1" = test ]; then
  printf 'ℹ tests 1\\nℹ pass 1\\nℹ fail 0\\n'
  kill -KILL $$
fi
echo 'SBOM is up to date.'
`;

/** The source of the report script. */
function source(): string {
  return readFileSync(new URL('../../test-report.ts', import.meta.url), 'utf8');
}

/**
 * What: Finds the number in the one line that sets a limit.
 * Why: The tests read the limits from the script and shorten them in a copy;
 *   both must mean the same line.
 * Security/quality: Comments do not count; they are blanked out, not removed,
 *   so the position still fits the source. No such line, or more than one, is
 *   a failure.
 */
function findLimit(text: string, name: keyof Limits): { value: string; start: number } {
  const code = text.replace(/^[ \t]*\/\*[\s\S]*?\*\//gmu, (comment) => comment.replace(/[^\n]/gu, ' '));
  const found = [...code.matchAll(new RegExp(`^((?:export )?const ${name} = )(\\d+);\\r?$`, 'gmu'))];
  assert.equal(found.length, 1, `scripts/test-report.ts must have exactly one line "const ${name} = <minutes>;"`);
  const [match] = found;
  return { value: match?.[2] ?? '', start: (match?.index ?? 0) + (match?.[1] ?? '').length };
}

/** The limits that are set in the report script. */
export function reportLimits(): Limits {
  const text = source();
  return { TEST_LIMIT_MINUTES: Number(findLimit(text, 'TEST_LIMIT_MINUTES').value), COMMAND_LIMIT_MINUTES: Number(findLimit(text, 'COMMAND_LIMIT_MINUTES').value) };
}

/**
 * What: Counts how often the report script turns its limit into milliseconds
 *   in the one accepted form.
 * Why: With a factor that is too large, a run with a short limit is only
 *   slower, which cannot be told from a slow machine. The source can.
 * Security/quality: Comments do not count. The bracket after it is part of
 *   the form, so a further factor right behind the number is not accepted.
 */
export function limitConversions(): number {
  const code = source().replace(/\/\*[\s\S]*?\*\//gu, '').replace(/(?:^|\s)\/\/.*$/gmu, '');
  return code.split('limitMinutes * 60_000)').length - 1;
}

/** The source of the report script with other limits and no other change. */
function withLimits(limits: Partial<Limits>): string {
  let text = source();
  for (const name of ['TEST_LIMIT_MINUTES', 'COMMAND_LIMIT_MINUTES'] as const) {
    const { value, start } = findLimit(text, name);
    text = `${text.slice(0, start)}${limits[name] ?? value}${text.slice(start + value.length)}`;
  }
  return text;
}

/**
 * What: Tells whether a process with this number belongs to the given folder.
 * Why: The system can give the number of an ended process to another one.
 * Security/quality: The random name of the folder is part of the command line
 *   of each process started here, so no other process is taken for one. Only
 *   the answer "no such process" (code 1) counts as ended; if the list cannot
 *   be read, that is an error.
 */
function belongsTo(folder: string, pid: number): boolean {
  try {
    return execFileSync('ps', ['-ww', '-o', 'command=', '-p', String(pid)], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).includes(basename(folder));
  } catch (error) {
    if ((error as { status?: unknown }).status === 1) return false;
    throw error;
  }
}

/**
 * What: The environment for the run: without the settings of an outer test
 *   run, of an outer npm and of git on this computer.
 * Why: NODE_TEST_CONTEXT, NODE_OPTIONS and the npm settings for workspaces
 *   would change how the inner commands run.
 * Security/quality: npm gets a folder of its own for its files and does not
 *   ask its server for a newer version. git does not look for a repository
 *   above the small project.
 */
function runEnv(repo: string, state: string): NodeJS.ProcessEnv {
  const env = Object.fromEntries(Object.entries(gitEnv(repo)).filter(([name]) => !/^(?:NODE_TEST_CONTEXT|NODE_OPTIONS|npm_.*)$/iu.test(name)));
  return { ...env, npm_config_cache: join(state, 'npm'), npm_config_update_notifier: 'false', GIT_CEILING_DIRECTORIES: dirname(repo) };
}

/**
 * What: Runs the report script once and waits for its end, but not longer
 *   than the shortened limit and a grace period.
 * Why: The script must end soon after a limit, even if a process holds on to
 *   its output. The end of the script counts, not the end of that output.
 * Security/quality: The project is a clean commit unless asked otherwise, so
 *   "all checks passed" is possible at all. The clean-up runs in every case:
 *   first the script, then the processes it left behind, then the folders.
 */
export async function runReport(after: (cleanUp: () => void) => void, limits: Partial<Limits>, behaviours: Partial<Record<Command, Behaviour>>, setting: Setting = {}): Promise<ReportRun> {
  const script = withLimits(limits);
  const state = mkdtempSync(join(tmpdir(), 'report-run-'));
  const folders: Array<() => void> = [() => rmSync(state, { recursive: true, force: true, maxRetries: 5 })];
  const noted = (kind: string): string[] => readdirSync(state).filter((f) => f.startsWith(`${kind}-`)).map((f) => f.slice(kind.length + 1));
  const alive = (pid: number): boolean => belongsTo(state, pid);
  let stopScript = (): void => {};
  after(() => {
    try {
      stopScript();
      for (const pid of noted('pid').map(Number)) if (alive(pid)) process.kill(pid, 'SIGKILL');
    } finally {
      for (const remove of folders) remove();
    }
  });
  const program = join(state, 'program.mjs');
  writeFileSync(program, PROGRAM);
  const command = (name: string, behaviour: Behaviour = 'pass'): string => `"${process.execPath}" "${program}" ${name} ${behaviour}`;
  const repo = makeRepo((remove) => folders.push(remove), [{
    add: {
      'scripts/test-report.ts': script,
      'package.json': JSON.stringify({ name: 'small', version: '1.0.0', private: true, type: 'module', scripts: { test: command('test', behaviours.test), typecheck: command('typecheck', behaviours.typecheck), 'sbom:check': command('sbom', behaviours['sbom:check']) } }),
      'references.json': JSON.stringify({ references: [{ id: 'example', checkedAt: '2026-01-01' }] }),
      'sites/media.json': JSON.stringify({ sites: [{ check: { status: 'ok' } }] }),
    },
  }]);
  gitIn(repo, 'checkout-index', '--all', '--index');
  const env = runEnv(repo, state);
  if (setting.withoutGit === true) rmSync(join(repo, '.git'), { recursive: true, maxRetries: 5 });
  if (setting.npmKilled === true) {
    const bin = join(state, 'bin');
    mkdirSync(bin);
    writeFileSync(join(bin, 'npm'), KILLED_NPM);
    chmodSync(join(bin, 'npm'), 0o755);
    env['PATH'] = `${bin}:${env['PATH'] ?? ''}`;
  }
  mkdirSync(join(state, 'out'));
  const out = join(state, 'out', 'report.md');
  const start = performance.now();
  const child = spawn(process.execPath, [join(repo, 'scripts', 'test-report.ts'), out], { cwd: repo, env, stdio: ['ignore', 'pipe', 'pipe'] });
  stopScript = () => void child.kill('SIGKILL');
  let printed = '';
  for (const stream of [child.stdout, child.stderr]) stream.setEncoding('utf8').on('data', (text: string) => { printed += text; });
  const closed = new Promise<void>((resolve) => void child.once('close', () => resolve()));
  const shortened = Math.max(0, ...Object.values(limits)) * 60_000;
  const code = await new Promise<number | null>((resolve, reject) => {
    const timer = setTimeout(stopScript, shortened + GRACE_MS);
    child.once('error', reject);
    child.once('exit', (exitCode) => {
      clearTimeout(timer);
      resolve(exitCode);
    });
  });
  const duration = performance.now() - start;
  // The last output can arrive after the end. A process left behind may still
  // hold these streams, so the wait is short and they are closed afterwards.
  await Promise.race([closed, sleep(5_000, undefined, { ref: false })]);
  child.stdout.destroy();
  child.stderr.destroy();
  const holder = noted('holder')[0];
  return {
    code,
    duration,
    report: existsSync(out) ? readFileSync(out, 'utf8') : '',
    printed,
    finished: (name) => noted('finished').includes(name === 'sbom:check' ? 'sbom' : name),
    holder: holder === undefined ? undefined : Number(holder),
    alive,
  };
}

/** Waits a short time for a process to be gone and tells whether it is. */
export async function isGone(run: ReportRun, pid: number): Promise<boolean> {
  for (let i = 0; i < 50 && run.alive(pid); i += 1) await sleep(100);
  return !run.alive(pid);
}
