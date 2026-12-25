/**
 * What: Tests how the workflow files are wired: which job waits for which,
 *   and that a release stops for a tag outside main.
 * Why: The checks help only if they run before any code of others, and a
 *   single missing line would take that away without any test failing.
 * Security/quality: Reads the files as text with the fixed indentation used
 *   here. A job or step that is not found is a failure, not a pass.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { gitEnv, gitIn, makeRepo } from './support/repo.ts';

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
