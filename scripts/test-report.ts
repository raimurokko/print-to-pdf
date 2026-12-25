/**
 * What: Writes a test report for the current version (test-report.md):
 *   version and commit, environment, results of tests, type checking and
 *   the SBOM check, the state of the reference data and the media list.
 * Why: Each release carries proof of how the tool was checked; it is
 *   attached to the release with its checksum (see the method document,
 *   section "Testing the tool").
 * Security/quality: Runs only the project's own commands, without a shell
 *   (arguments as a list). The report holds no user names or folder
 *   paths. Any failed check is stated in the report and gives exit code 1.
 */
import { execFile } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';
import { arch, release, type } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const OUT = process.argv[2] ?? join(root, 'test-report.md');

/** Runs a command in the project folder and returns code and output. */
function run(command: string, args: readonly string[]): Promise<{ code: number; output: string }> {
  return new Promise((resolve) => {
    execFile(command, [...args], { cwd: root, maxBuffer: 64 * 1024 * 1024, timeout: 20 * 60_000 }, (error, stdout, stderr) => {
      const code = error === null ? 0 : typeof (error as { code?: unknown }).code === 'number' ? (error as { code: number }).code : 1;
      resolve({ code, output: `${String(stdout)}\n${String(stderr)}` });
    });
  });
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
  const commit = (await run('git', ['rev-parse', '--short', 'HEAD'])).output.trim().split('\n')[0] ?? '';
  const dirty = (await run('git', ['status', '--porcelain'])).output.trim() !== '';
  const tests = await run('npm', ['test']);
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
  const ok = !failedTests && typecheck.code === 0 && sbom.code === 0 && !dirty;
  const lines = [
    `# Test report – print-to-pdf ${pkg.version}`,
    '',
    `- Date: ${new Date().toISOString()}`,
    `- Commit: ${commit}${dirty ? ' (working tree not clean)' : ''}`,
    `- Environment: ${type()} ${release()} (${arch()}), Node.js ${process.version}`,
    `- Overall: ${ok ? 'all checks passed' : 'NOT all checks passed'}`,
    '',
    '## Automatic tests',
    '',
    '| Package | Tests | Passed | Failed |',
    '|---|---|---|---|',
    ...perPackage.map((p, i) => `| ${workspaces[i] ?? `#${i + 1}`} | ${p.tests} | ${p.pass} | ${p.fail} |`),
    '',
    '## Other checks',
    '',
    `- Type checking: ${typecheck.code === 0 ? 'passed' : 'FAILED'}`,
    `- SBOM: ${clean(sbom.output.trim().split('\n').filter((l) => /SBOM/u.test(l)).pop() ?? (sbom.code === 0 ? 'ok' : 'FAILED'))}`,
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
    if (failedTests) lines.push(clean(tests.output.split('\n').filter((l) => /✖|not ok|Error/u.test(l)).slice(0, 80).join('\n')));
    if (typecheck.code !== 0) lines.push(clean(typecheck.output.slice(0, 4000)));
    if (sbom.code !== 0) lines.push(clean(sbom.output.slice(0, 2000)));
    lines.push('```', '');
  }
  await writeFile(OUT, lines.join('\n'));
  console.log(`${ok ? 'All checks passed.' : 'Some checks failed.'} Written: ${clean(OUT)}`);
  process.exitCode = ok ? 0 : 1;
}

if (import.meta.main) await main();
