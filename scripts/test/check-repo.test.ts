/**
 * What: Tests the repository check on small repositories made for it.
 * Why: Each rule must be shown to stop what it is meant to stop, and to let
 *   everything else pass.
 * Security/quality: All tool and file names here are made up. Invisible
 *   characters are written as escapes.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test, type TestContext } from 'node:test';
import { ACTIONS, EXCLUDED, TOOL_FILES, checkRepository, contentFindings, nameFindings, workflowFindings, type Lists } from '../check-repo.ts';
import { gitEnv, gitIn, makeRepo, put, type TestCommit } from './support/repo.ts';

const HASH = 'a'.repeat(40);
const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');
/** Made-up names and actions in place of the real lists. */
const LISTS: Lists = {
  toolFiles: new Set([sha256('robots-rules.md')]),
  excluded: new Map([[7, new Set([sha256('madeupx')])]]),
  actions: new Set([`actions/checkout@${HASH}`, `actions/cache/restore@${HASH}`]),
};
const CLEAN: TestCommit = { add: { 'README.md': 'Hello\n', '.gitignore': 'dist/\n', '.github/workflows/ci.yml': `jobs:\n  a:\n    steps:\n      - uses: actions/checkout@${HASH} # v1\n` } };

/** Checks the last commit of a new repository with these commits. */
function check(t: TestContext, ...commits: TestCommit[]): string[] {
  return checkRepository({ root: makeRepo((f) => t.after(f), commits), commit: 'HEAD', ...LISTS });
}

test('a clean repository passes, read from git and from the working tree', (t) => {
  assert.deepEqual(check(t, CLEAN), []);
  assert.deepEqual(checkRepository({ root: makeRepo((f) => t.after(f), [CLEAN]), ...LISTS }), []);
});

test('names starting with a dot are refused unless the full path is on the list', () => {
  for (const path of ['.gitattributes', '.gitignore', '.npmrc', '.github/workflows/ci.yml', '.github/workflows/release.yml', '.github/workflows/runner-probe.yml', '.github/workflows/scheduled.yml', 'docs/a.b.md']) {
    assert.deepEqual(nameFindings(path), [], path);
  }
  for (const path of ['.sometool/settings.json', '.sometoolrc', 'docs/.sometool/a.json', 'docs/.gitignore', 'packages/cli/.npmrc', 'docs/.github/workflows/ci.yml', '.GitIgnore', '.gitignore/a', '\uff0esometool/a.json']) {
    assert.equal(nameFindings(path).length, 1, path);
  }
});

test('only the known workflow files may be under .github', () => {
  for (const path of ['.github/setup.js', '.github/workflows/other.yml', '.github/workflows/ci.yaml', '.github/actions/a/action.yml', '.github']) {
    assert.equal(nameFindings(path).length, 1, path);
  }
});

test('tool files are found by fingerprint, in any folder and any case', () => {
  for (const path of ['robots-rules.md', 'docs/a/Robots-Rules.MD', 'ROBOTS-RULE\u017f.md', 'robots-rules.md/a.txt']) {
    assert.deepEqual(nameFindings(path, LISTS), ['settings or instruction file of a developer tool'], path);
  }
  assert.deepEqual(nameFindings('docs/my-robots-rules.md', LISTS), []);
});

test('the built-in fingerprints are complete SHA-256 values', () => {
  assert.ok(TOOL_FILES.size > 10);
  for (const f of TOOL_FILES) assert.match(f, /^[0-9a-f]{64}$/u);
});

test('without other lists, the real ones hold', () => {
  const read = (file: string): Buffer => readFileSync(new URL(`../../.github/workflows/${file}`, import.meta.url));
  for (const file of ['ci.yml', 'release.yml', 'runner-probe.yml', 'scheduled.yml']) assert.deepEqual(contentFindings(`.github/workflows/${file}`, read(file)), []);
  assert.equal(contentFindings('.github/workflows/ci.yml', Buffer.from(`- uses: actions/checkout@${HASH}\n`)).length, 1);
  assert.equal(ACTIONS.size, 5);
  for (const action of ACTIONS) assert.match(action, /^actions\/[\w-]+@[0-9a-f]{40}$/u);
  assert.deepEqual([...EXCLUDED].map(([length, names]) => [length, names.size]), [[6, 1], [9, 1]]);
  for (const names of EXCLUDED.values()) for (const name of names) assert.match(name, /^[0-9a-f]{64}$/u);
});

test('workflows may only use the actions on the list', () => {
  for (const line of [`      - uses: actions/checkout@${HASH}`, `        uses: actions/cache/restore@${HASH} # v1.2.3`, '      # What: tests', '      - run: npm test', '        run: a && b >&2 2>&1 & c']) {
    assert.deepEqual(workflowFindings(line, LISTS.actions), [], line);
  }
  for (const line of [
    `      - uses: other/checkout@${HASH}`,
    `      - uses: actions/checkout@${'b'.repeat(40)}`,
    '      - uses: actions/checkout@v7',
    `      - uses: actions/checkout@${HASH.slice(1)}`,
    `      - uses: actions/../other/thing@${HASH}`,
    '      - uses: ./local',
    '      - uses: docker://alpine:3',
    `      - "uses": other/thing@${HASH}`,
    `      - {name: a, uses: other/thing@${HASH}}`,
    '      - uses:\n          other/thing@v1',
    '      - uses : other/thing@v1',
    '      - "\\x75ses": other/thing@v1',
    '      - "\\u0075ses": other/thing@v1',
    '      - "\\U00000075ses": other/thing@v1',
    `      - USES: actions/checkout@${HASH}`,
    '      - ? "a"',
    '    ? a',
    '    steps: [ ? "a',
    '      - { ? "a',
    '      - { a: b, ? "a',
    '    &a b: c',
    '    a: &a',
    '    a: [&a b]',
    '    a: {b: c,&a d: e}',
    '    Container: made-up/image',
    '      - "a\\',
    '      - !!binary dXNlcw==: other/thing@v1',
    '      - !<tag:example.org,2000:a> b: c',
    '%TAG ! tag:example.org,2000:',
    '    container: made-up/image',
    '    "services" : {}',
    '      - { name: "a\n          # b", uses: other/thing@v1 }',
    '      - { name: "a\n          # b", "\\x75ses": other/thing@v1 }',
    '          # b", uses: other/thing@v1 }',
    '          # b", "\\x75ses": other/thing@v1 }',
    '      # comment\r      - uses: other/thing@v1',
    '      # comment\u2028      - uses: other/thing@v1',
    `      - uses: actions/checkout@${HASH} # v1\u0085      - uses: other/thing@v1`,
  ]) {
    assert.notEqual(workflowFindings(line, LISTS.actions).length, 0, line);
  }
});

test('the workflow rule is applied to files under .github', (t) => {
  const found = check(t, CLEAN, { add: { '.github/workflows/ci.yml': 'a:\n  - uses: other/thing@v1\n' } });
  assert.equal(found.length, 1);
  assert.match(found[0] ?? '', /^\.github\/workflows\/ci\.yml:2: "uses"/u);
});

test('invisible characters are found, with line and code', () => {
  for (const c of ['\u200b', '\u200d', '\u202e', '\u2066', '\ufeff', '\u00ad', '\u061c', '\u3164', '\u2800', '\u{e0041}', '\u{e0100}', '\ufe01', '\ue000', '\u0085', '\u2028', '\u001b', '\r']) {
    const code = c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, '0');
    assert.deepEqual(contentFindings('a.md', Buffer.from(`one\ntwo${c}x\n`)), [`a.md:2: invisible character U+${code}`]);
  }
  // Also as the very first character, where it marks the encoding.
  assert.equal(contentFindings('a.md', Buffer.from('\ufeffone\n')).length, 1);
  assert.equal(nameFindings('docs/a\u200b.md').length, 1);
});

test('the emoji selector is allowed once after a symbol only', () => {
  assert.deepEqual(contentFindings('a.md', Buffer.from('\u26a0\ufe0f short\r\n\tend\n')), []);
  assert.equal(contentFindings('a.md', Buffer.from('\u26a0\ufe0f\ufe0f')).length, 1);
  assert.equal(contentFindings('a.md', Buffer.from('a\ufe0f')).length, 1);
});

test('only known binary types may hold anything but UTF-8 text', () => {
  assert.deepEqual(contentFindings('docs/a.png', Buffer.from('\0\u202e')), []);
  for (const path of ['src/a.ts', 'src/a.png.js', 'src/a.exe']) {
    assert.equal(contentFindings(path, Buffer.from('\0\u202e')).length, 1);
    for (const bytes of [[0x41, 0xff, 0x42], [0x41, 0xad], [0xed, 0xa0, 0x80]]) assert.equal(contentFindings(path, Buffer.from(bytes)).length, 1);
  }
  assert.deepEqual(contentFindings('docs/a.png', Buffer.from([0x41, 0xff])), []);
  assert.equal(contentFindings('.github/workflows/ci.yml', Buffer.from('uses: x', 'utf16le')).length, 1);
});

test('a file that a later commit removed again is found in the history', (t) => {
  const found = check(t, CLEAN, { add: { 'docs/.sometool/run.json': '{}', 'docs/Robots-Rules.md': 'x' } }, { remove: ['docs/.sometool/run.json', 'docs/Robots-Rules.md'] });
  assert.equal(found.length, 2);
  for (const f of found) assert.match(f, /^commit [0-9a-f]{7}: docs\//u);
});

test('a file that only merge commits brought in and took out is found in the history', (t) => {
  // No commit with a single parent ever shows this name.
  const found = check(
    t,
    CLEAN,
    { add: { 'a.txt': 'a' } },
    { add: { 'b.txt': 'b' }, parents: [0] },
    { add: { '.sometoolrc': 'x', 'b.txt': 'b' }, parents: [1, 2] },
    { remove: ['.sometoolrc'], parents: [3, 1] },
  );
  assert.equal(found.length, 1);
  assert.match(found[0] ?? '', /^commit [0-9a-f]{7}: \.sometoolrc: /u);
});

test('a clone without its full history is refused', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN, { add: { 'a.txt': 'a' } }]);
  put(root, join('.git', 'shallow'), `${gitIn(root, 'rev-parse', 'HEAD')}\n`);
  assert.throws(() => checkRepository({ root }), /shallow/u);
});

test('a commit is read from git, whatever the working tree and index hold', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN, { add: { '.sometoolrc': 'x', 'a.md': 'one\ntwo\u202e\n', 'b.txt': '' } }]);
  gitIn(root, 'read-tree', 'HEAD^');
  assert.deepEqual(checkRepository({ root, range: 'HEAD^', ...LISTS }), []);
  assert.deepEqual(checkRepository({ root, commit: 'HEAD', ...LISTS }), ['.sometoolrc: name starting with a dot that is not on the list', 'a.md:2: invisible character U+202E']);
  assert.deepEqual(checkRepository({ root, commit: 'HEAD^', ...LISTS }), []);
  assert.throws(() => checkRepository({ root, commit: 'no-such-commit' }));
});

test('the working tree is checked as well, with new files on request', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN, { add: { 'a.md': 'a\n' } }]);
  put(root, 'a.md', 'a\u200b\n');
  put(root, '.sometoolrc', 'x');
  assert.deepEqual(checkRepository({ root, ...LISTS }), ['a.md:1: invisible character U+200B']);
  assert.equal(checkRepository({ root, untracked: true, ...LISTS }).length, 2);
});

test('only the messages up to the checked commit count', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN, { message: 'Hidden \u200b here' }]);
  assert.equal(checkRepository({ root, commit: 'HEAD', ...LISTS }).length, 1);
  assert.deepEqual(checkRepository({ root, commit: 'HEAD^', ...LISTS }), []);
});

test('messages are checked, also of older commits', (t) => {
  const found = check(
    t,
    { ...CLEAN, message: `Change\n\n${'Co-Authored'}-By: Someone <a@example.org>` },
    { message: `Change\n\n${'Generated'} with something` },
    { message: 'About MadeUpXs' },
    { message: 'Hidden\n\nfurther \u200b down' },
    { message: `Change \u0001\n${'Co-Authored'}-By: Someone <a@example.org>` },
    { message: 'Last\r\n\r\none\n' },
  );
  assert.deepEqual(found.map((f) => f.replace(/^commit [0-9a-f]{7}: /u, '')).sort(), [
    'co-author or generator line in the message',
    'co-author or generator line in the message',
    'co-author or generator line in the message',
    'excluded name in the message',
    'invisible character in the message',
    'invisible character in the message',
  ]);
});

test('excluded names, internal references and home folders are found', () => {
  assert.deepEqual(nameFindings('docs/xMadeUpXx.md', LISTS), ['excluded name in the file name']);
  for (const [line, reason] of [
    ['see xMadeUpXx', 'excluded name'],
    [`see ${'ADR'}-0000`, 'reference to internal planning'],
    [`see ${'Phase'} 0`, 'reference to internal planning'],
    [['', 'Users', 'someone', 'a'].join('/'), 'absolute home-directory path'],
    [['', 'home', 'someone', 'a'].join('/'), 'absolute home-directory path'],
  ] as const) {
    assert.deepEqual(contentFindings('a.md', Buffer.from(`one\n${line}\n`), LISTS), [`a.md:2: ${reason}`]);
  }
});

test('names that Windows reads in another way, or that are not UTF-8, are refused', () => {
  for (const path of ['a\\b.md', 'a.md:b', 'docs/a.md.', 'docs/a.md ', ' docs/a.md', 'docs /a.md', 'docs./a.md', 'docs/a\ufffd.md', 'a.code-workspace', 'docs/A.Code-Workspace', 'a.code-workspac\uff45']) {
    assert.equal(nameFindings(path).length, 1, path);
  }
  assert.deepEqual(nameFindings('docs/a b.c-d_e.md'), []);
});

test('links and other repositories are refused, in both ways of reading', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN]);
  const id = gitIn(root, 'rev-parse', 'HEAD:README.md');
  gitIn(root, 'update-index', '--add', '--cacheinfo', `120000,${id},a-link`, '--cacheinfo', `160000,${gitIn(root, 'rev-parse', 'HEAD')},vendor/a`, '--cacheinfo', `100755,${id},run.sh`);
  const expected = ['a-link', 'vendor/a'].map((f) => `${f}: link or other repository instead of a plain file`);
  assert.deepEqual(checkRepository({ root, ...LISTS }), expected);
  assert.deepEqual(checkRepository({ root, commit: gitIn(root, '-c', 'user.name=T', '-c', 'user.email=t@example.org', 'commit-tree', '-p', 'HEAD', '-m', 'x', gitIn(root, 'write-tree')), ...LISTS }), expected);
  // A folder in the place of a tracked file.
  mkdirSync(join(root, 'README.md'));
  assert.equal(checkRepository({ root, ...LISTS }).length, 3);
});

test('executable files are read, in both ways of reading', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN, { add: { 'run.sh': 'a\u200b\n' } }]);
  gitIn(root, 'checkout-index', '--all');
  gitIn(root, 'update-index', '--chmod=+x', 'run.sh');
  const commit = gitIn(root, '-c', 'user.name=T', '-c', 'user.email=t@example.org', 'commit-tree', '-p', 'HEAD', '-m', 'x', gitIn(root, 'write-tree'));
  assert.match(gitIn(root, 'ls-tree', commit, 'run.sh'), /^100755 /u);
  assert.deepEqual(checkRepository({ root, ...LISTS }), ['run.sh:1: invisible character U+200B']);
  assert.deepEqual(checkRepository({ root, commit, ...LISTS }), ['run.sh:1: invisible character U+200B']);
});

test('content that git does not have is an error', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN]);
  gitIn(root, 'update-index', '--add', '--cacheinfo', `100644,${'1'.repeat(40)},a.md`);
  const commit = gitIn(root, '-c', 'user.name=T', '-c', 'user.email=t@example.org', 'commit-tree', '-p', 'HEAD', '-m', 'x', gitIn(root, 'write-tree', '--missing-ok'));
  assert.throws(() => checkRepository({ root, commit, ...LISTS }), /git gave no content for a\.md/u);
});

test('.gitattributes holds only the settings on the list', () => {
  const real = readFileSync(new URL('../../.gitattributes', import.meta.url), 'utf8');
  assert.deepEqual(contentFindings('.gitattributes', Buffer.from(real)), []);
  assert.deepEqual(contentFindings('.gitattributes', Buffer.from('  # note\r\n\r\n*.pdf binary\r\n')), []);
  for (const line of ['a.md filter=made-up', '*.ts -diff', 'a.md linguist-generated', 'a.md Working-Tree-Encoding=UTF-16', 'a.md text working-tree-encoding=UTF-16', '*.md binary', '*.pdf binary diff', ' *.pdf binary', '\u00a0# a']) {
    assert.deepEqual(contentFindings('.gitattributes', Buffer.from(`${real}${line}\n`)).map((f) => f.replace(/:\d+: /u, ': ')), ['.gitattributes: setting that is not on the list (ATTRIBUTES in scripts/check-repo.ts)'], line);
  }
});

test('a file cannot be hidden by storing it in another encoding', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN, { add: { '.gitattributes': 'a.md working-tree-encoding=UTF-16LE-BOM\n', 'a.md': 'a\u200b\n' } }]);
  gitIn(root, 'checkout-index', '--all');
  const rule = '.gitattributes:1: setting that is not on the list (ATTRIBUTES in scripts/check-repo.ts)';
  assert.deepEqual(checkRepository({ root, ...LISTS }), [rule, 'a.md: neither UTF-8 text nor of a known binary type']);
  assert.deepEqual(checkRepository({ root, commit: 'HEAD', ...LISTS }), [rule, 'a.md:1: invisible character U+200B']);
});

test('both ways of reading find the same in the same commit', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN, { add: { 'a.md': 'a\u200b\n', '.github/workflows/ci.yml': '- uses: a/b@v1\n', 'src/b.ts': '\0', 'c .md': 'xmadeupx' } }]);
  gitIn(root, 'checkout-index', '--all');
  const found = checkRepository({ root, ...LISTS });
  assert.equal(found.length, 4);
  assert.deepEqual(checkRepository({ root, commit: 'HEAD', ...LISTS }), found);
});

test('files git ignores are not read', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN]);
  gitIn(root, 'checkout-index', '--all');
  mkdirSync(join(root, 'dist'));
  put(root, 'dist/a.md', '\u200b');
  assert.deepEqual(checkRepository({ root, untracked: true, ...LISTS }), []);
});

test('replaced objects do not hide what a commit really holds', (t) => {
  const root = makeRepo((f) => t.after(f), [CLEAN, { add: { 'a.md': 'a\u200b\n' } }, { remove: ['a.md'] }]);
  gitIn(root, 'replace', 'HEAD^', 'HEAD');
  assert.equal(checkRepository({ root, commit: 'HEAD^', ...LISTS }).length, 1);
});

test('the first commit counts when the history up to an older commit is checked', (t) => {
  const root = makeRepo((f) => t.after(f), [{ add: { ...CLEAN.add, '.sometoolrc': 'x' } }, { remove: ['.sometoolrc'] }]);
  assert.equal(checkRepository({ root, range: 'HEAD^', ...LISTS }).length, 1);
});

test('the command ends with 1 on findings and 2 on wrong arguments', (t) => {
  const root = makeRepo((f) => t.after(f), [{ add: { 'README.md': 'Hello\n' } }, { add: { '.some\u202etoolrc': 'x' } }]);
  mkdirSync(join(root, 'scripts'));
  copyFileSync(fileURLToPath(new URL('../check-repo.ts', import.meta.url)), join(root, 'scripts', 'check-repo.ts'));
  const script = join(root, 'scripts', 'check-repo.ts');
  const start = (...args: string[]) => spawnSync(process.execPath, [script, ...args], { env: gitEnv(root), encoding: 'utf8' });
  const run = (...args: string[]): number | null => start(...args).status;
  const found = start('--commit', 'HEAD');
  assert.equal(found.status, 1);
  assert.ok(found.stderr.includes('.some\\u{202e}toolrc: '), found.stderr);
  assert.ok(!found.stderr.includes('\u202e'));
  assert.equal(run('--commit', 'HEAD^'), 0);
  assert.equal(run('--commit'), 2);
  assert.equal(run('--commit', 'HEAD', '--untracked'), 2);
  assert.equal(run('--other'), 2);
  assert.equal(run('HEAD^', 'HEAD'), 2);
  assert.equal(run('--commit', 'no-such-commit'), 1);
  // As in a version of Node that does not know the value.
  writeFileSync(script, readFileSync(script, 'utf8').replaceAll('import.meta.main', 'undefined'));
  assert.equal(run('--commit', 'HEAD^'), 1);
});
