/**
 * What: Writes a test report for the current version (test-report.md):
 *   version and commit, environment, results of tests, type checking and
 *   the SBOM check, the state of the reference data and the media list.
 * Why: Each release carries proof of how the tool was checked; it is
 *   attached to the release with its checksum (see the method document,
 *   section "Testing the tool").
 * Security/quality: Runs only the project's own commands, without a shell
 *   (arguments as a list), each with a time limit. The report holds no user
 *   names or folder paths. Any failed or stopped check is stated in the
 *   report and gives exit code 1.
 */
import { spawn } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';
import { arch, constants, release, type } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const OUT = process.argv[2] ?? join(root, 'test-report.md');

/**
 * What: Time limit of `npm test`, in minutes.
 * Why: All tests run one after the other here, which takes more than half an
 *   hour on a slow machine.
 * Security/quality: The release job that makes this report must have a larger
 *   limit, or it ends before the report can name the reason.
 */
const TEST_LIMIT_MINUTES = 90;

/**
 * What: Time limit of every other command, in minutes.
 * Why: Type checking, the SBOM check and git take far less than that.
 * Security/quality: A command that hangs cannot hold up the report for long.
 */
const COMMAND_LIMIT_MINUTES = 20;

/**
 * What: The most output kept per stream (standard output, error output).
 * Why: The output is held in memory until the report is written.
 * Security/quality: More than this is an error and stops the command, so a
 *   command that prints without end cannot use up the memory.
 */
const OUTPUT_LIMIT_MIB = 64;

/**
 * What: Time a command has to end after being asked to, in milliseconds.
 * Why: Tests can then still close their browser and remove their files.
 * Security/quality: Kept short, as a cancelled build is itself ended by force
 *   a few seconds later.
 */
const GRACE_MS = 5_000;

/** What became of a command. */
interface Result {
  /** The command as typed, for the report. */
  readonly name: string;
  /** Exit code; never 0 for a command that was stopped. */
  readonly code: number;
  /** All output up to the end, or up to the stop. */
  readonly output: string;
  /** Why the command was stopped; missing if it ended by itself. */
  readonly stopped: string | undefined;
}

/** Ends the command that is running, if any, and waits for that. */
let endCurrent = (): Promise<void> => Promise.resolve();
/** Set once this script has been asked to end. */
let interrupted = false;

/**
 * What: Ends a process group: asks first, and ends by force what is still
 *   there after the grace period.
 * Why: npm starts a shell, that starts node, and that starts one process per
 *   test file. Ending only npm would leave the others running.
 * Security/quality: The system does not give the number of a group to others
 *   while a process is left in it. So the group is watched all the time, and
 *   once it is gone (or not ours to signal) the number is not used again.
 */
async function endGroup(leader: number): Promise<void> {
  const signal = (name: NodeJS.Signals | 0): boolean => {
    try {
      return process.kill(-leader, name);
    } catch {
      return false;
    }
  };
  let there = signal('SIGTERM');
  for (const end = performance.now() + GRACE_MS; there && performance.now() < end; there = signal(0)) await sleep(50);
  if (there) signal('SIGKILL');
}

/**
 * What: Runs a command in the project folder, in a process group of its own,
 *   and returns its exit code and output. It is stopped if it takes too long
 *   or prints too much.
 * Why: Only a group can be ended as a whole, with all that the command has
 *   started.
 * Security/quality: No shell. When the command ends, whatever it left running
 *   is ended too. A process that has moved to another group can keep the
 *   output open; it is not waited for longer than the grace period.
 */
function run(command: string, args: readonly string[], limitMinutes = COMMAND_LIMIT_MINUTES): Promise<Result> {
  return new Promise((resolve) => {
    const child = spawn(command, [...args], { cwd: root, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
    const { promise: outputEnd, resolve: outputEnded } = Promise.withResolvers<void>();
    child.once('close', () => outputEnded());
    let stopped: string | undefined;
    let startError = '';
    const collect = (stream: typeof child.stdout): Buffer[] => {
      const chunks: Buffer[] = [];
      let room = OUTPUT_LIMIT_MIB * 1024 * 1024;
      stream.on('data', (chunk: Buffer) => {
        if (room > 0) chunks.push(chunk.subarray(0, room));
        room -= chunk.length;
        if (room < 0) stop(`stopped for printing more than ${OUTPUT_LIMIT_MIB} MiB`);
      });
      return chunks;
    };
    const finish = async (): Promise<void> => {
      clearTimeout(timer);
      if (child.pid !== undefined) await endGroup(child.pid);
      const late = setTimeout(outputEnded, GRACE_MS);
      await outputEnd;
      clearTimeout(late);
      child.stdout.destroy();
      child.stderr.destroy();
      child.unref();
      const output = `${Buffer.concat(stdout).toString()}\n${Buffer.concat(stderr).toString()}${startError}`;
      // After an interruption no further command may start.
      if (!interrupted) resolve({ name: [command, ...args].join(' '), code: stopped === undefined ? child.exitCode ?? 1 : 1, output, stopped });
    };
    let finishing: Promise<void> | undefined;
    const end = (): Promise<void> => (finishing ??= finish());
    const stop = (reason: string): void => {
      // Only the first reason counts; the end of a command clears the timer.
      stopped ??= reason;
      void end();
    };
    const timer = setTimeout(() => stop(`stopped after ${limitMinutes} minutes`), limitMinutes * 60_000);
    const stdout = collect(child.stdout);
    const stderr = collect(child.stderr);
    child.once('error', (error) => {
      startError = String(error);
      void end();
    });
    child.once('exit', () => void end());
    endCurrent = end;
  });
}

/**
 * What: Ends the running command and then this script when asked to end
 *   (Ctrl+C, a cancelled build, a closed terminal). No report is written.
 * Why: The commands have groups of their own, so Ctrl+C does not reach them.
 * Security/quality: Nothing goes on in the background, and the exit code says
 *   that the script was interrupted (128 plus the number of the signal).
 */
function endOnSignals(): void {
  for (const name of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
    process.on(name, () => {
      interrupted = true;
      void endCurrent().then(() => process.exit(128 + constants.signals[name]));
    });
  }
}

/** Says for the report why a command did not pass, and which one it was. */
function problem(result: Result): string {
  return `${result.stopped ?? 'failed'} (${result.name})`;
}

/** Removes the project path from text, so no folder names leak. */
function clean(text: string): string {
  return text.split(root).join('<repo>/').replace(/\/(Users|home)\/[^/\s]+/gu, '/<home>');
}

/**
 * What: Collects all results and writes the report.
 * Why: One command before each release.
 * Security/quality: Reads only files of the repository.
 */
async function main(): Promise<void> {
  const pkg = JSON.parse(await readFile(join(root, 'package.json'), 'utf8')) as { version: string };
  const head = await run('git', ['rev-parse', '--short', 'HEAD']);
  const tree = await run('git', ['status', '--porcelain']);
  const commit = head.code === 0 ? head.output.trim().split('\n')[0] ?? '' : 'unknown';
  const dirty = tree.code === 0 && tree.output.trim() !== '';
  const failedGit = [head, tree].filter((r) => r.code !== 0);
  const tests = await run('npm', ['test'], TEST_LIMIT_MINUTES);
  const workspaces = ['cli', 'core', 'extension-chrome', 'scripts'];
  const counts = [...tests.output.matchAll(/^ℹ (tests|pass|fail) (\d+)$/gmu)].map((m) => [m[1] as string, Number(m[2])] as const);
  const perPackage: Array<{ tests: number; pass: number; fail: number }> = [];
  for (let i = 0; i + 2 < counts.length; i += 3) perPackage.push({ tests: counts[i]?.[1] ?? 0, pass: counts[i + 1]?.[1] ?? 0, fail: counts[i + 2]?.[1] ?? 0 });
  const typecheck = await run('npm', ['run', 'typecheck']);
  const sbom = await run('npm', ['run', 'sbom:check']);
  const refs = JSON.parse(await readFile(join(root, 'references.json'), 'utf8')) as { references: Array<{ id: string; asOf?: string; checkedAt: string }> };
  const media = JSON.parse(await readFile(join(root, 'sites', 'media.json'), 'utf8')) as { sites: Array<{ check?: { status?: string; date?: string } }> };
  const statuses = new Map<string, number>();
  for (const s of media.sites) statuses.set(s.check?.status ?? 'unchecked', (statuses.get(s.check?.status ?? 'unchecked') ?? 0) + 1);
  const failedTests = perPackage.some((p) => p.fail > 0) || tests.code !== 0;
  const ok = !failedTests && typecheck.code === 0 && sbom.code === 0 && failedGit.length === 0 && !dirty;
  const lines = [
    `# Test report – print-to-pdf ${pkg.version}`,
    '',
    `- Date: ${new Date().toISOString()}`,
    `- Commit: ${commit}${dirty ? ' (working tree not clean)' : ''}${failedGit.map((r) => `; ${problem(r)}`).join('')}`,
    `- Environment: ${type()} ${release()} (${arch()}), Node.js ${process.version}`,
    `- Overall: ${ok ? 'all checks passed' : 'NOT all checks passed'}`,
    '',
    '## Automatic tests',
    '',
    '| Package | Tests | Passed | Failed |',
    '|---|---|---|---|',
    ...perPackage.map((p, i) => `| ${workspaces[i] ?? `#${i + 1}`} | ${p.tests} | ${p.pass} | ${p.fail} |`),
    ...(tests.stopped === undefined ? [] : ['', `The tests did not finish: ${problem(tests)}. The table can lack packages, and the last one in it can be incomplete.`]),
    '',
    '## Other checks',
    '',
    `- Type checking: ${typecheck.code === 0 ? 'passed' : `FAILED${typecheck.stopped === undefined ? '' : `, ${problem(typecheck)}`}`}`,
    `- SBOM: ${sbom.stopped !== undefined ? `FAILED, ${problem(sbom)}` : clean(sbom.output.trim().split('\n').filter((l) => /SBOM/u.test(l)).pop() ?? (sbom.code === 0 ? 'ok' : 'FAILED'))}`,
    '',
    '## Reference data (references.json)',
    '',
    '| Reference | As of | Last checked |',
    '|---|---|---|',
    ...refs.references.map((r) => `| ${r.id} | ${r.asOf ?? '–'} | ${r.checkedAt} |`),
    '',
    '## Media list (sites/media.json)',
    '',
    ...[...statuses].sort((a, b) => b[1] - a[1]).map(([status, n]) => `- ${status}: ${n}`),
    '',
  ];
  if (!ok) {
    lines.push('## Output of failed checks', '');
    if (dirty) lines.push('The working tree has changes that are not committed; a release report must be made from a clean commit.', '');
    lines.push('```text');
    for (const r of failedGit) lines.push(clean(`${problem(r)}\n${r.output.trim().slice(0, 2000)}`));
    if (failedTests) lines.push(clean(tests.output.split('\n').filter((l) => /✖|not ok|Error/u.test(l)).slice(0, 80).join('\n')));
    if (typecheck.code !== 0) lines.push(clean(typecheck.output.slice(0, 4000)));
    if (sbom.code !== 0) lines.push(clean(sbom.output.slice(0, 2000)));
    lines.push('```', '');
  }
  await writeFile(OUT, lines.join('\n'));
  // What: Prints the whole report if a check did not pass.
  // Why: A failed release build does not upload the file, so it would be lost
  //   with the machine.
  // Security/quality: The build log is public. This is the text of the
  //   report, which is cleaned and meant to be public, nothing more.
  if (!ok) console.log(lines.join('\n'));
  console.log(`${ok ? 'All checks passed.' : 'Some checks failed.'} Written: ${clean(OUT)}`);
  process.exitCode = ok ? 0 : 1;
}

if (import.meta.main) {
  endOnSignals();
  await main();
}
