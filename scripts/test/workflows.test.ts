/**
 * What: Tests how the workflow files are wired: which job waits for which,
 *   that a release stops for a tag outside main, that the two test jobs
 *   together run every test file on every system, that a release build has
 *   time for all tests and says so if it had not, and that the job with
 *   write and signing rights does only what is listed here.
 * Why: The checks help only if they run before any code of others, and a
 *   single missing line would take that away without any test failing. The
 *   same goes for a test file that neither of the two test jobs runs.
 * Security/quality: Reads the files as text with the fixed indentation used
 *   here. A job or step that is not found is a failure, not a pass.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { globSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, sep } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gitEnv, gitIn, makeRepo } from './support/repo.ts';
import { isGone, limitConversions, reportLimits, runReport } from './support/report.ts';
import type { ReportRun } from './support/report.ts';

/** A workflow without its comments. */
function withoutComments(file: string): string {
  const text = readFileSync(new URL(`../../.github/workflows/${file}`, import.meta.url), 'utf8');
  return text.split('\n').filter((l) => !/^\s*#/u.test(l)).join('\n');
}

/** The jobs of a workflow: name to text without comments. */
function jobs(file: string): Map<string, string> {
  const parts = (withoutComments(file).split('\njobs:\n')[1] ?? '').split(/^ {2}([\w-]+):\n/mu).slice(1);
  return new Map(parts.flatMap((name, i): Array<[string, string]> => (i % 2 === 0 ? [[name, parts[i + 1] ?? '']] : [])));
}

/** The jobs a job waits for, directly or through others. */
function waitsFor(all: Map<string, string>, name: string): string[] {
  const direct = /^ {4}needs: ([\w-]+)$/mu.exec(all.get(name) ?? '')?.[1];
  return direct === undefined ? [] : [direct, ...waitsFor(all, direct)];
}

/** The conditions in a job, in order. */
function conditions(text = ''): string[] {
  return text.split('\n').filter((l) => /^\s*(?:- )?if:/u.test(l)).map((l) => l.trim());
}

/** Leaves open the commit and version of actions; check-repo.ts lists those. */
const plain = (text: string): string => text.replace(/@[0-9a-f]{40} # v[\d.]+$/gmu, '@<commit>');

/** The two jobs that share the test files; the first also does the rest. */
const PARTS = ['test', 'test-part-2'] as const;
/** What to do when the two test jobs do not fit together. */
const BOTH = 'change the jobs "test" and "test-part-2" in ci.yml together';

/**
 * What: Tells whether a file name looks like that of a test file.
 * Why: The jobs run only *.test.ts. A file named *.spec.ts or *-test.ts would
 *   never run, and nobody would notice.
 * Security/quality: Wider than the patterns in ci.yml on purpose, and upper
 *   and lower case count the same, so such a name is a failure.
 */
const looksLikeTest = (name: string): boolean => /[._-](?:test|spec)\./iu.test(name);

/** The lines of one of the two test jobs, without comments and blank lines. */
function testJob(name: (typeof PARTS)[number]): string[] {
  const text = jobs('ci.yml').get(name) ?? assert.fail(`ci.yml has no job "${name}", so half of the test files would not run; ${BOTH}`);
  return text.split('\n').filter((l) => l.trim() !== '');
}

/**
 * What: Splits a test job into the lines before its steps and the steps.
 * Why: The two jobs must have the same head, but not the same steps.
 * Security/quality: A step keeps all its lines, so a key added to it, or a
 *   command carried on in the next line, makes it a different step.
 */
function headAndSteps(name: (typeof PARTS)[number]): { head: string[]; steps: string[] } {
  const lines = testJob(name);
  const at = lines.indexOf('    steps:');
  assert.notEqual(at, -1, `the job "${name}" has no line "steps:"`);
  return { head: lines.slice(0, at), steps: lines.slice(at + 1).join('\n').split(/\n(?= {6}- )/u) };
}

/**
 * What: The test command of a job: its part, the number of parts and its
 *   patterns.
 * Why: Node runs all files if the switch stands after the patterns, and it
 *   ends with code 0 if no file fits them. The job would be green each time.
 * Security/quality: Only this one form is accepted, with nothing before or
 *   after it, so "|| true" or a second command is a failure.
 */
function testCommand(name: (typeof PARTS)[number]): { part: string; patterns: string[] } {
  const lines = testJob(name).filter((l) => /--test-shard|\bnpm (?:run )?test\b/u.test(l));
  assert.equal(lines.length, 1, `the job "${name}" must run the tests exactly once; found: ${JSON.stringify(lines)}`);
  const [, part = '', patterns = ''] = /^ {6}- run: node --test --test-shard=(\d+\/\d+)((?: "[\w*./-]+")+)$/u.exec(lines[0] ?? '')
    ?? assert.fail(`the job "${name}" must run the tests as: - run: node --test --test-shard=<part>/2 "<pattern>" ... (the switch before the patterns, nothing after them); found: ${lines[0]?.trim()}`);
  return { part, patterns: patterns.trim().slice(1, -1).split('" "') };
}

test('the workflows start on the events they are meant for', () => {
  const start = (file: string): string => /^on:\n(?:[ ]+.*\n)+/mu.exec(withoutComments(file))?.[0] ?? '';
  assert.equal(start('ci.yml'), 'on:\n  push:\n    branches: [main]\n  pull_request:\n  workflow_dispatch:\n');
  assert.equal(start('release.yml'), "on:\n  push:\n    tags: ['v*.*.*']\n");
  // Every push to main has a run of its own that no later one stops.
  assert.ok(withoutComments('ci.yml').includes("\n  group: ci-${{ github.event_name == 'push' && github.sha || github.ref }}\n"));
});

test('no job can be left out or fail without notice', () => {
  for (const file of ['ci.yml', 'release.yml']) for (const [name, text] of jobs(file)) assert.doesNotMatch(text, /^ {4}if:|continue-on-error/mu, `${file} ${name}`);
  assert.deepEqual(conditions(jobs('ci.yml').get('guard')), ['if: ${{ !cancelled() }}']);
  assert.deepEqual(conditions(jobs('release.yml').get('on-main')), []);
});

test('every job but the check of the workflow files waits for the guard job, which installs nothing', () => {
  const all = jobs('ci.yml');
  assert.ok(all.size > 5);
  for (const name of all.keys()) if (name !== 'guard' && name !== 'workflows') assert.ok(waitsFor(all, name).includes('guard'), name);
  assert.doesNotMatch(`${all.get('guard')}${all.get('workflows')}`, /\bnp[mx]\b/u);
  const guard = all.get('guard') ?? '';
  assert.match(guard, /^ {10}fetch-depth: 0$/mu);
  assert.match(guard, /^ {8}run: node scripts\/check-repo\.ts --commit HEAD$/mu);
  // The commit GitHub made for the event, not another one, and no group that
  // could stop this job alone.
  assert.doesNotMatch(guard, /^\s+(?:ref|concurrency):/mu);
  assert.ok(guard.includes('        if: ${{ !cancelled() }}\n        shell: bash\n        env:\n'));
  assert.ok(guard.includes('        run: |\n          case "$EVENT" in\n            pull_request)'));
  for (const line of [`pull_request) node scripts/lock-check.ts --base 'HEAD^1' ;;`, 'push) node scripts/lock-check.ts --base "$BEFORE" ;;', 'workflow_dispatch)\n              node scripts/lock-check.ts --all\n              node scripts/lock-check.ts --base "$(git merge-base refs/remotes/origin/main HEAD)" ;;', '>&2; exit 1 ;;', 'EVENT: ${{ github.event_name }}\n          BEFORE: ${{ github.event.before }}\n']) assert.ok(guard.includes(line), line);
});

test('the signatures of the installed packages are checked', () => {
  assert.match(jobs('ci.yml').get('test') ?? '', /^ {8}if: matrix\.os == 'ubuntu-latest' && matrix\.node == 26\n {8}run: npm audit signatures$/mu);
});

test('every release job waits for the check that the tag is on main', () => {
  const all = jobs('release.yml');
  assert.deepEqual([...all.keys()], ['on-main', 'mceliece', 'build', 'publish']);
  assert.match(all.get('on-main') ?? '', /^ {10}fetch-depth: 0$/mu);
  for (const name of [...all.keys()].slice(1)) assert.ok(waitsFor(all, name).includes('on-main'), name);
});

test('the check accepts a commit of main and refuses any other', (t) => {
  const command = /^ {8}run: git (.+)$/mu.exec(jobs('release.yml').get('on-main') ?? '')?.[1]?.split(' ') ?? assert.fail('no command found');
  const root = makeRepo((f) => t.after(f), [{ add: { a: 'a' } }, { add: { a: 'b' } }, { add: { a: 'c' }, parents: [0] }]);
  const run = (): number | null => spawnSync('git', command, { cwd: root, env: gitEnv(root) }).status;
  assert.notEqual(run(), 0, 'main is unknown');
  // Mark 3 is HEAD; its parent is the first commit. Main moves along.
  gitIn(root, 'update-ref', 'refs/remotes/origin/main', 'HEAD^');
  assert.equal(run(), 1, 'the commit is not on main');
  gitIn(root, 'update-ref', 'refs/remotes/origin/main', 'HEAD');
  assert.equal(run(), 0);
  gitIn(root, 'update-ref', '--no-deref', 'HEAD', 'HEAD^');
  assert.equal(run(), 0, 'an older commit of main');
});

test('the two test jobs together run every test file', () => {
  const [first, second] = PARTS.map(testCommand);
  assert.deepEqual([first?.part, second?.part], ['1/2', '2/2'], `"test" runs part 1/2 and "test-part-2" part 2/2; ${BOTH}`);
  assert.deepEqual(second?.patterns, first?.patterns, `both jobs need the same patterns in the same order, or files are left out; ${BOTH}`);
  const root = fileURLToPath(new URL('../../', import.meta.url));
  // Not found with a pattern, so a mistake in the patterns cannot hide here.
  const below = (dir: string): string[] => readdirSync(join(root, dir), { withFileTypes: true }).flatMap((e) => {
    if (e.name === 'node_modules' || e.name === '.git') return [];
    return e.isDirectory() ? below(`${dir}${e.name}/`) : looksLikeTest(e.name) ? [`${dir}${e.name}`] : [];
  });
  const files = below('').sort();
  assert.notEqual(files.length, 0, 'no test file found');
  const run = (first?.patterns ?? []).flatMap((p) => globSync(p, { cwd: root })).map((f) => f.split(sep).join('/')).sort();
  const left = files.filter((f) => !run.includes(f));
  assert.deepEqual(left, [], `no test job runs these files: ${left.join(', ')}; move them to packages/<name>/test/ or scripts/test/ and name them *.test.ts, or ${BOTH}`);
  assert.deepEqual(run, files, `the patterns in ci.yml must find each test file only once, and nothing else; ${BOTH}`);
});

/**
 * What: Lets Node share out five small test files and looks at which tests
 *   really ran in each part.
 * Why: The jobs rely on Node to give each file to exactly one part, in every
 *   Node version they use.
 * Security/quality: Looks at the names of the tests, because Node also ends
 *   with code 0 when it ran none. NODE_TEST_CONTEXT, set for this file by
 *   its own test run, would make the inner run skip every file, so it is
 *   taken out, as is NODE_OPTIONS. Works only in a new temporary folder.
 */
test('Node gives every test file to exactly one of two parts', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'test-parts-'));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 5 }));
  for (const [i, path] of ['packages/a/test/a.test.ts', 'packages/a/test/b.test.ts', 'packages/b/test/a.test.ts', 'packages/b/test/deep/b.test.ts', 'scripts/test/a.test.ts'].entries()) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), `import { test } from 'node:test';\ntest('file ${i + 1}', () => {});\n`);
  }
  // Windows does not tell upper and lower case apart in these names.
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !['NODE_TEST_CONTEXT', 'NODE_OPTIONS'].includes(name.toUpperCase())));
  const ran = (part: number): string[] => {
    const r = spawnSync(process.execPath, ['--test', '--test-reporter=tap', `--test-shard=${part}/2`, 'packages/*/test/**/*.test.ts', 'scripts/test/**/*.test.ts'], { cwd: root, env, encoding: 'utf8', timeout: 60_000 });
    const names = [...r.stdout.matchAll(/^\s*ok \d+ - (file \d)\s*$/gmu)].map((m) => m[1] ?? '').sort();
    assert.notEqual(names.length, 0, `part ${part} ran no test at all (code ${r.status}): ${r.stdout}${r.stderr}`);
    return names;
  };
  assert.deepEqual(ran(1), ['file 1', 'file 3', 'file 5']);
  assert.deepEqual(ran(2), ['file 2', 'file 4']);
});

/**
 * What: Compares the second test job, line by line, with what follows from
 *   the first one, and allows only the known steps before the tests.
 * Why: The matrix is written twice, as YAML anchors are not allowed here.
 *   With another start folder or other Node options, a job could run no
 *   test and still be green. This file runs in one of the two parts itself,
 *   so "test" must also start it on its own, or it could be missing with them.
 * Security/quality: Everything not listed is a failure, so no key has to be
 *   thought of in advance. Only the commit and version of an action are left
 *   open; the repository check has the list of those.
 */
test('the two test jobs are set up alike and nothing changes how the tests run', () => {
  const top = withoutComments('ci.yml').split('\n').filter((l) => /^\S/u.test(l));
  assert.deepEqual(top, ['name: CI', 'on:', 'permissions:', 'concurrency:', 'jobs:'], 'ci.yml may have only these keys at the top level; "env" or "defaults" there could keep the tests from running');
  const first = headAndSteps('test');
  const keys = testJob('test').filter((l) => !l.startsWith('     ')).map((l) => l.replace(/^( {4}[\w-]+:).*$/u, '$1').trim());
  assert.deepEqual(keys, ['needs:', 'name:', 'strategy:', 'runs-on:', 'timeout-minutes:', 'steps:'], 'the job "test" may have only these keys; "env" or "defaults" could keep the tests from running');
  const { patterns } = testCommand('test');
  const run = (part: number): string => `      - run: node --test --test-shard=${part}/2 ${patterns.map((p) => `"${p}"`).join(' ')}`;
  assert.deepEqual(first.steps.slice(0, 6).map(plain), [
    '      - uses: actions/checkout@<commit>\n        with:\n          fetch-depth: 0\n          persist-credentials: false',
    '      - uses: actions/setup-node@<commit>\n        with:\n          node-version: ${{ matrix.node }}',
    '      - run: npm ci',
    '      - run: npm run typecheck',
    run(1),
    "      - name: Both parts together run every test file\n        env:\n          NODE_OPTIONS: ''\n        run: node scripts/test/workflows.test.ts",
  ], 'the job "test" must start with exactly these steps; other steps belong after the tests, as they could change how the tests run');
  const expected = [
    ...first.head.map((l) => (l.startsWith('    name: ') ? `${l} / part 2` : l)),
    '    steps:',
    ...first.steps.slice(0, 3),
    run(2),
  ].join('\n');
  assert.equal(testJob('test-part-2').join('\n'), expected, `"test-part-2" must be the same as "test" up to "npm ci", then run part 2/2 and nothing else; ${BOTH}`);
});

/**
 * What: Works out the names of all test jobs from the matrix and compares
 *   them with the full list.
 * Why: These names are the required checks of the main branch. A system
 *   taken out of both jobs would leave them alike, and nothing else here
 *   would notice.
 * Security/quality: The lines that decide on the system, the Node version
 *   and the exception for pull requests must be there letter by letter.
 */
test('the test jobs have the names and systems that the required checks expect', () => {
  const names = (pullRequest: boolean): string[] => PARTS.flatMap((job) => {
    const { head, steps } = headAndSteps(job);
    const end = head.indexOf('    runs-on: ${{ matrix.os }}');
    assert.notEqual(end, -1, `the job "${job}" must run on \${{ matrix.os }}, or a system is not tested; ${BOTH}`);
    const strategy = head.slice(head.indexOf('    strategy:'), end);
    const list = (key: string): string[] => new RegExp(`^ {8}${key}: \\[([\\w., -]+)\\]$`, 'mu').exec(strategy.join('\n'))?.[1]?.split(', ') ?? assert.fail(`the job "${job}" has no list "${key}" in its matrix`);
    const os = list('os');
    const node = list('node');
    assert.deepEqual(strategy, [
      '    strategy:',
      '      fail-fast: false',
      '      matrix:',
      `        os: [${os.join(', ')}]`,
      `        node: [${node.join(', ')}]`,
      `        exclude: \${{ github.event_name == 'pull_request' && fromJSON('[{"os":"macos-26","node":24}]') || fromJSON('[]') }}`,
    ], `the matrix of the job "${job}" may leave out only macos-26 with Node 24, only in pull requests; ${BOTH}`);
    assert.ok(steps[1]?.endsWith('\n          node-version: ${{ matrix.node }}'), `the job "${job}" must use the Node version of the matrix; ${BOTH}`);
    const name = head.find((l) => l.startsWith('    name: '))?.slice(10) ?? assert.fail(`the job "${job}" has no name`);
    return os.flatMap((o) => node.filter((n) => !(pullRequest && o === 'macos-26' && n === '24')).map((n) => name.replace('${{ matrix.os }}', o).replace('${{ matrix.node }}', n)));
  });
  const inPullRequests = [
    'ubuntu-latest / Node 24',
    'ubuntu-latest / Node 26',
    'macos-26 / Node 26',
    'windows-latest / Node 24',
    'windows-latest / Node 26',
    'ubuntu-latest / Node 24 / part 2',
    'ubuntu-latest / Node 26 / part 2',
    'macos-26 / Node 26 / part 2',
    'windows-latest / Node 24 / part 2',
    'windows-latest / Node 26 / part 2',
  ];
  const hint = 'these names are required checks of the main branch: change the list there, this test and both jobs together';
  assert.deepEqual(names(true).sort(), [...inPullRequests].sort(), hint);
  assert.deepEqual(names(false).sort(), [...inPullRequests, 'macos-26 / Node 24', 'macos-26 / Node 24 / part 2'].sort(), hint);
});

/**
 * What: Compares the time limit of the release job "build" with the limits in
 *   the report script it runs.
 * Why: If the job ended first, there would be no report that names the
 *   reason, and the version tag would be used up.
 * Security/quality: Both numbers come from the files, without comments. A
 *   number that is missing or there twice is a failure.
 */
test('the release build has at least 20 minutes more than the tests in it', () => {
  const build = jobs('release.yml').get('build') ?? assert.fail('release.yml has no job "build"');
  assert.match(build, /^ {8}run: mkdir -p out && npm run report -- out\/test-report\.md$/mu, 'the job "build" must run the report script');
  const lines = build.split('\n').filter((l) => l.includes('timeout-minutes'));
  assert.equal(lines.length, 1, `the job "build" needs exactly one time limit, and none on a step; found: ${JSON.stringify(lines)}`);
  const minutes = Number(/^ {4}timeout-minutes: (\d+)$/u.exec(lines[0] ?? '')?.[1] ?? assert.fail(`no time limit of the job "build" found in: ${lines[0]}`));
  const limits = reportLimits();
  assert.deepEqual(limits, { TEST_LIMIT_MINUTES: 90, COMMAND_LIMIT_MINUTES: 20 });
  assert.ok(minutes >= limits.TEST_LIMIT_MINUTES + 20, `the job "build" ends after ${minutes} minutes, but the tests alone may take ${limits.TEST_LIMIT_MINUTES}; it needs at least 20 more`);
});

/**
 * What: Checks what every run of the report script must give: a report, the
 *   exit code that fits it, and exactly the expected limits named in it.
 * Why: All cases below need the same checks.
 * Security/quality: An empty list means that no stop may be named, so an
 *   ordinary failure cannot be passed off as one that was only too slow.
 */
function checkReport(run: ReportRun, passed: boolean, stoppedAfter: readonly number[]): void {
  const all = `code ${run.code}\n${run.printed}\n${run.report}`;
  assert.notEqual(run.code, null, `the report script did not end by itself in time: ${all}`);
  assert.notEqual(run.report, '', `no report was written: ${all}`);
  assert.equal(run.code, passed ? 0 : 1, all);
  assert.ok(run.report.split('\n').includes(`- Overall: ${passed ? 'all checks passed' : 'NOT all checks passed'}`), all);
  const named = new Set([...run.report.matchAll(/stopped after (\S+) minutes/gu)].map((m) => Number(m[1])));
  assert.deepEqual([...named], stoppedAfter, `the report must name exactly these limits in "stopped after <number> minutes": ${all}`);
}

/**
 * What: Lets the real report script run commands that take too long, fail,
 *   are ended by a signal or cannot work, with limits of a few seconds.
 * Why: A release build that was too slow must say so, and on the console too:
 *   the file is lost with the machine if the build fails. It must also end if a
 *   process started by the tests goes on and keeps the output open, or the
 *   job would hang until its own limit and leave no report.
 * Security/quality: Only the two numbers are changed in the copy. A limit is
 *   never a race that a slow machine can lose: commands that must end have
 *   the full limit, and where a process must have started before the limit,
 *   a second try has more time. The cases run at the same time, because they
 *   mostly wait.
 */
test('the report tells how the commands ended', {
  concurrency: true,
  skip: process.platform === 'win32' ? 'the report script calls npm without a shell, which Windows does not allow; reports are made on Linux and macOS only' : false,
}, async (t) => {
  // Powers of two, so the limits are whole milliseconds without rounding.
  const short = 1 / 32;
  await Promise.all([
    t.test('tests that take too long are stopped, and the later checks still run', async (t) => {
      // The slow type check takes longer than the limit of the tests.
      const run = await runReport((f) => t.after(f), { TEST_LIMIT_MINUTES: short }, { test: 'hang', typecheck: 'slow' });
      checkReport(run, false, [short]);
      assert.ok(run.finished('typecheck'), 'the type check must still run, with its own limit');
      assert.ok(run.finished('sbom:check'), 'the SBOM check must still run');
      assert.match(run.report, /^- Type checking: passed$/mu);
      assert.ok(run.printed.includes(`stopped after ${short} minutes`), `the console must name the stop as well: ${run.printed}`);
    }),
    t.test('a limit in minutes lasts that many minutes', async (t) => {
      assert.equal(limitConversions(), 1, 'scripts/test-report.ts must have "limitMinutes * 60_000" exactly once, as the full time of the timer');
      // Nothing else in this run takes long, so a limit that is too short
      // shows. A slow machine only makes the run longer.
      const limit = 1 / 8;
      const run = await runReport((f) => t.after(f), { TEST_LIMIT_MINUTES: limit }, { test: 'hang' });
      checkReport(run, false, [limit]);
      assert.ok(run.duration >= limit * 60_000, `the tests were stopped too early: the whole run took ${Math.round(run.duration)} ms, the limit is ${limit * 60_000} ms`);
    }),
    t.test('a process that ignores the request to end is ended as well', async (t) => {
      for (const limit of [1 / 16, 1 / 2]) {
        const run = await runReport((f) => t.after(f), { TEST_LIMIT_MINUTES: limit }, { test: 'hold' });
        // On a very slow machine the limit can come before that process.
        if (run.holder === undefined && limit < 1 / 2) continue;
        assert.ok(run.holder !== undefined, `the process that ignores the request never started: ${run.printed}`);
        checkReport(run, false, [limit]);
        assert.ok(await isGone(run, run.holder), 'a process started by the tests is still running after the report');
        return;
      }
    }),
    ...(['typecheck', 'sbom:check'] as const).map((command) => t.test(`${command} has the limit of the other commands, not that of the tests`, async (t) => {
      // The slow tests take longer than the limit of the other commands.
      const run = await runReport((f) => t.after(f), { COMMAND_LIMIT_MINUTES: short }, { test: 'slow', [command]: 'hang' });
      checkReport(run, false, [short]);
      assert.ok(run.finished('test'), 'the tests must have their own limit');
      if (command === 'typecheck') assert.doesNotMatch(run.report, /^- Type checking: passed$/mu);
    })),
    t.test('a test that fails is not called stopped', async (t) => {
      const run = await runReport((f) => t.after(f), {}, { test: 'fail' });
      checkReport(run, false, []);
      assert.match(run.report, /^✖ broken on purpose$/mu);
      assert.match(run.printed, /^✖ broken on purpose$/mu, 'the console must show the failed test as well');
    }),
    t.test('tests ended by a signal have not passed, even with good figures', async (t) => {
      const run = await runReport((f) => t.after(f), {}, {}, { npmKilled: true });
      checkReport(run, false, []);
      // The figures show that the tests got as far as the signal.
      assert.match(run.report, /^\| cli \| 1 \| 1 \| 0 \|$/mu);
      assert.match(run.report, /^- Type checking: passed$/mu);
      assert.match(run.report, /^- SBOM: SBOM is up to date\.$/mu);
    }),
    t.test('a report without an answer from git has not passed', async (t) => {
      const run = await runReport((f) => t.after(f), {}, {}, { withoutGit: true });
      checkReport(run, false, []);
      const commit = run.report.split('\n').find((l) => l.startsWith('- Commit: ')) ?? '';
      for (const command of ['git rev-parse --short HEAD', 'git status --porcelain']) assert.ok(commit.includes(`failed (${command})`), `the line with the commit must name "${command}"; found: ${commit}`);
      assert.match(run.report, /^- Type checking: passed$/mu);
    }),
    t.test('a run without any failure gives code 0 and keeps the console short', async (t) => {
      const run = await runReport((f) => t.after(f), {}, {});
      checkReport(run, true, []);
      assert.doesNotMatch(run.printed, /# Test report|- Overall:/u, 'the report belongs on the console only if something failed');
    }),
  ]);
});

/**
 * What: Compares the release job "publish" with its full text, line by line.
 * Why: It is the only job that may write releases and sign. One more step,
 *   command or right there would reach every user of a release.
 * Security/quality: Everything not listed is a failure, so nothing has to be
 *   thought of in advance. Only comments, blank lines and the commit and
 *   version of an action are left open; the repository check has the list of
 *   those.
 */
test('the job that may write and sign does exactly what is listed here', () => {
  const publish = jobs('release.yml').get('publish') ?? assert.fail('release.yml has no job "publish"');
  assert.deepEqual(plain(publish).split('\n').filter((l) => l.trim() !== ''), [
    '    needs: build',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: 15',
    '    permissions:',
    '      contents: write',
    '      id-token: write',
    '      attestations: write',
    '    steps:',
    '      - uses: actions/download-artifact@<commit>',
    '        with:',
    '          name: release-files',
    '          path: out',
    '      - name: Check the file set against SHA256SUMS.txt',
    '        shell: bash',
    '        run: |',
    '          cd out',
    '          sha256sum --check --strict SHA256SUMS.txt',
    `          listed="$(awk '{print $2}' SHA256SUMS.txt | sort)"`,
    `          present="$(find . -maxdepth 1 -type f ! -name SHA256SUMS.txt -printf '%P\\n' | sort)"`,
    '          if [ "${listed}" != "${present}" ]; then',
    '            echo "Release files and SHA256SUMS.txt do not match." >&2',
    '            exit 1',
    '          fi',
    '          if find . -mindepth 1 ! -type f -print -quit | grep -q .; then',
    '            echo "Unexpected non-file entry in the release files." >&2',
    '            exit 1',
    '          fi',
    '      - uses: actions/attest-build-provenance@<commit>',
    '        with:',
    '          subject-path: |',
    '            out/evidence-pdf-chrome-extension-*.zip',
    '            out/mceliece-tools-*.tar.gz',
    '            out/print-to-pdf.cdx.json',
    '            out/print-to-pdf.spdx.json',
    '            out/test-report.md',
    '            out/SHA256SUMS.txt',
    '      - name: Draft release',
    '        env:',
    '          GH_TOKEN: ${{ github.token }}',
    '        run: |',
    '          gh release create "${GITHUB_REF_NAME}" out/* --repo "${GITHUB_REPOSITORY}" --draft --verify-tag --title "print-to-pdf ${GITHUB_REF_NAME#v}" --notes "Draft - notes follow."',
  ], 'the job "publish" may write releases and sign: change it and this list only together, after a review');
});

/**
 * What: Checks the rights and the top-level keys of the release workflow
 *   outside the job "publish".
 * Why: The other jobs run code of others. With write or signing rights, that
 *   code could change releases or sign its own files.
 * Security/quality: Looks at every line that has to do with rights, wherever
 *   it stands. Keys in quotes are refused, as they could be spelt in a way
 *   that this search does not see.
 */
test('no other part of the release has write or signing rights', () => {
  const text = withoutComments('release.yml');
  const lines = text.split('\n');
  assert.deepEqual(lines.filter((l) => /^\S/u.test(l)), ['name: Release', 'on:', 'permissions:', 'jobs:'], 'release.yml may have only these keys at the top level');
  assert.ok(text.includes('\npermissions:\n  contents: read\njobs:\n'), 'the workflow itself may only read the repository');
  assert.deepEqual(lines.filter((l) => /^\s*(?:- )?(?:["'?]|[\w-]+\s+:)/u.test(l)), [], 'write keys without quotes and without a blank before the colon');
  const publish = jobs('release.yml').get('publish') ?? assert.fail('release.yml has no job "publish"');
  const others = text.replace(publish, () => '').split('\n');
  const rights = others.flatMap((l, i) => (/permissions|id-token|attestations|\bwrite\b/iu.test(l) ? [`${l}|${others[i + 1]}|${others[i + 2]}`] : []));
  assert.deepEqual(rights, [
    'permissions:|  contents: read|jobs:',
    '    permissions:|      contents: read|    steps:',
  ], 'only the job "publish" may have more than the right to read');
});
