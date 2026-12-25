/**
 * What: Checks the repository, on its own files or on any commit without
 *   checking it out:
 *   - no references to private planning documents, no absolute
 *     home-directory paths, no co-author or generator lines in commit
 *     messages, and none of a small set of excluded names;
 *   - names that start with a dot only from a short list, and only the
 *     known workflow files under .github;
 *   - no settings or instruction files of developer tools;
 *   - workflows use only a fixed list of actions from GitHub itself, each at
 *     one commit, and no container images;
 *   - only plain files, no links and no other repositories;
 *   - text files are valid UTF-8 without invisible characters.
 *   The rules for names also hold for every commit in the history.
 * Why: Local hooks can be skipped or missing on another computer; a check
 *   in continuous integration cannot. Harmful code in a repository often
 *   sits in settings files that a developer tool runs as soon as the folder
 *   is opened, so such files must not get in, not even for a single
 *   commit.
 * Security/quality: Uses only Node and git, so it can run before any
 *   dependency is installed. Excluded names and tool file names are not
 *   written here; only their SHA-256 fingerprints are. By default only
 *   files tracked by git are read; with --untracked, new files that git
 *   does not ignore are read as well; with --commit, everything comes from
 *   git and nothing from the working tree. Continuous integration uses
 *   --commit, because git can write a file to disk in another encoding than
 *   the one others will read. Exit code 1 on any finding.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

/** SHA-256 fingerprints of excluded names, by length of the name. */
type Excluded = ReadonlyMap<number, ReadonlySet<string>>;
export const EXCLUDED: Excluded = new Map([
  [6, new Set(['c857d09db23e6822e3600bc06ad8d58f92ed62bc8efd81c753f77048662cb97d'])],
  [9, new Set(['c70eca6b0f88f44d81a41311647e50fda1ac454ec04ffd442b0eb4743a993131'])],
]);
const INTERNAL = /(^|[^A-Za-z0-9])ADR-?[0-9]{4}([^0-9]|$)|[Pp]hase ?[0-9]/u;
const HOME_PATH = /\/Users\/[^/ ]+\/|\/home\/[^/ ]+\//u;
const TRAILER = /^(co-authored-by|generated[- ]with)\b/imu;

/**
 * What: The only paths that may hold a name starting with a dot, written
 *   in full from the top folder.
 * Why: Developer tools keep their settings in dot files and dot folders; a
 *   list of what is allowed also stops tools nobody knows yet.
 * Security/quality: The same names in a subfolder are findings (a nested
 *   .npmrc or .gitattributes would change rules unnoticed). Under .github
 *   only these workflows may exist. A new entry is a deliberate change
 *   that shows up in review.
 */
const DOT_PATHS: ReadonlySet<string> = new Set([
  '.gitattributes',
  '.gitignore',
  '.npmrc',
  '.github/workflows/ci.yml',
  '.github/workflows/release.yml',
  '.github/workflows/runner-probe.yml',
  '.github/workflows/scheduled.yml',
]);

/**
 * What: SHA-256 fingerprints of the lower-cased names of settings and
 *   instruction files of developer tools that do not start with a dot.
 * Why: Such a file steers a tool as soon as it opens the folder, and the
 *   list of dot names cannot catch it.
 * Security/quality: Compared with every part of a path, in any folder and
 *   any upper or lower case. New names must be added by hand.
 */
export const TOOL_FILES: ReadonlySet<string> = new Set([
  '1a292f4e7e381a9ed48da6ddc9df0a06951f22a68bdd11391e63dce698730e41',
  '33b8bb80766a21fd5894871ffb6e9be4bd034d870629e385cfeecc4589df3bf2',
  '38f7cf0b4ff37a008fbb79d2f153f9b854944b52fa50c97c0d4b0edc47426bc3',
  '3e0472dd4c66bdfb357315f1cd94143bd45cd98f56f6242acb1214852c7d2d99',
  '4c82cac5ff25026e6dd60fd93f9b0e9b48711ee66053aa603f8c8a49a64cd1d6',
  '57543469dc4da5956387c2716e2f1c98029ae7e3efe363fdd3b6d0e03907c7db',
  '65e12b385a1d8a9feb3d0baedf45aa10495c305eee52ae76067834c894c68ff4',
  '6f37eb69ebc88f2b571eed0193cede30bb633be3a1f73cb29c2f809ed4fb81bf',
  '75a9ad93a9a52fefa2d90250efd9d06d1eb013a0bb9e9798b32105c1500bc355',
  '8478dc8715bd3bb5375896278c40bfe10884164a7b33c421a880384076f1f8f2',
  '8aef172a30311f5764ef76bb56d70972c951f74cbee52df34f5f11228b014b3e',
  '946d27622e0c193000d8b0d2a581dde58aac239be1a9ed7dee732f5c6280f85b',
  'b951327c37d8a1ed4d5ed18908681f6aca718ecdfe174aa39cf2237547f92fe7',
  'c45be9992b5b6fb9e8d07ce91575073294df40e6bf9159a451ab054c85345d48',
  'd7016e6c489be3b1e90851fb6abdda67e371a64dee6e2ff203c56b4fdf93d206',
  'ec581a4c7d4791a9bf8090b756022806ea37a9ae92a1c6fcc2d6d22a078e636a',
  'ecee6c46c6981c95179c81965facac64fc0193e13a42dae1a36d0d49ef39647a',
]);

/**
 * What: Characters nobody can see: zero width, direction marks, tags,
 *   variation selectors, private use, control characters other than tab and
 *   line ends, and a line end of its own kind (U+0085, U+2028, U+2029, a
 *   lone CR).
 * Why: They can hide instructions or make code look different from what it
 *   does. Where one is needed, it is written as an escape.
 * Security/quality: The one exception is the emoji selector U+FE0F directly
 *   after a symbol, as in a warning sign; more of them in a row stay a
 *   finding, so nothing can be hidden in them.
 */
const INVISIBLE = /(?!(?<=\p{Extended_Pictographic})\ufe0f)[\p{Default_Ignorable_Code_Point}\p{Cf}\p{Co}\p{Zl}\p{Zp}\u2800]|(?![\t\n\r])\p{Cc}|\r(?!\n|$)/u;

/**
 * What: The only lines .gitattributes may hold, besides comments.
 * Why: Its settings decide how git writes a file to disk and what a review
 *   shows of it: a file could look different there, or not show up at all.
 * Security/quality: Compared letter by letter. A new line is a deliberate
 *   change that shows up in review.
 */
const ATTRIBUTES: ReadonlySet<string> = new Set([
  '* text=auto eol=lf',
  '*.pdf binary',
  '*.png binary',
  '*.tsr binary',
  '*.zip binary',
  '*.gz binary',
  '*.wacz binary',
  'packages/*/test/fixtures/** binary',
]);

/** File types whose content is not text and is not read line by line. */
const BINARY = /\.(?:gz|pdf|png|tsr|wacz|zip)$/u;

/** A step that uses an action, on one line. */
const USES = /^\s*(?:- )?uses: (\S+)(?: +#.*)?$/u;

/**
 * What: Spellings that can hide a key of a workflow, with the way out.
 * Why: The rules for workflows look for words. YAML can write or repeat a
 *   key without the word being there.
 * Security/quality: None of them is needed here. The reasons say what to
 *   write instead, so nobody has to weaken a rule to get on.
 */
const SPELLINGS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\\$/u, 'a backslash at the end of a line can hide a key; write one line, or several commands'],
  [/\\[xuU][0-9a-fA-F]{2}/u, 'an escaped character can hide a key; write the character itself'],
  [/^\s*(?:- +)*\?(?:\s|$)|[[{,]\s*\?(?:\s|$)/u, 'a key after "?" can be missed; write "key: value"'],
  [/!!|!</u, 'a YAML tag can hide a key; leave it out'],
  [/^%/u, 'a YAML directive can hide a key; do not start a line with "%"'],
  [/(?:^|[\s{[,:])&[^\s&,[\]{}]/u, 'a YAML anchor can hide a key; write the text out again, or put a blank after "&" in a command'],
];

/**
 * What: The only actions workflows may use, each at one commit.
 * Why: An address with a commit hash alone does not show who wrote that
 *   commit; a copy of the repository can answer under the same address.
 * Security/quality: Each hash was compared with the release tag of the
 *   original repository. Do the same before changing a line here.
 */
export const ACTIONS: ReadonlySet<string> = new Set([
  // v4.2.2
  'actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8',
  // v7.0.1
  'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
  // v8.0.2
  'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333',
  // v7.2.0
  'actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce',
  // v7.0.2
  'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9',
]);

/**
 * What: Tells whether a text contains one of the excluded names.
 * Why: See the module comment.
 * Security/quality: Every substring of the right length inside each run of
 *   letters is hashed, so the check also finds names inside longer words,
 *   like the hooks' substring search.
 */
export function hasExcludedName(text: string, excluded: Excluded = EXCLUDED): boolean {
  for (const run of text.toLowerCase().match(/[a-z]+/gu) ?? []) {
    for (const [length, hashes] of excluded) {
      for (let i = 0; i + length <= run.length; i += 1) {
        if (hashes.has(createHash('sha256').update(run.slice(i, i + length)).digest('hex'))) return true;
      }
    }
  }
  return false;
}

/** The lists of names and actions; tests put made-up ones in their place. */
export interface Lists {
  readonly toolFiles?: ReadonlySet<string>;
  readonly excluded?: Excluded;
  readonly actions?: ReadonlySet<string>;
}

/**
 * What: Tells what is wrong with the name of a file (full path).
 * Why: The same rules hold for the files of today and for every name that
 *   any commit in the history touched.
 * Security/quality: Names are brought to one spelling first (Unicode form
 *   and case), because some file systems treat other spellings as the same
 *   file. The allowed dot paths must match exactly, letter by letter. A
 *   backslash, a colon, or a blank or dot at the edge means something else
 *   on Windows than in git, so such names are refused, as are names that
 *   are not valid UTF-8 (git's output then holds U+FFFD).
 */
export function nameFindings(path: string, { toolFiles = TOOL_FILES, excluded = EXCLUDED }: Lists = {}): string[] {
  const findings: string[] = [];
  if (hasExcludedName(path, excluded)) findings.push('excluded name in the file name');
  if (INVISIBLE.test(path)) findings.push('invisible character in the file name');
  if (path.includes('\ufffd')) findings.push('file name that is not valid UTF-8');
  if (/\\|:|(?:^|\/)\s|[\s.](?:\/|$)/u.test(path)) findings.push('file name that Windows reads in another way');
  if (/\.code-workspace$/iu.test(path.normalize('NFKC'))) findings.push('workspace settings of an editor');
  const parts = path.split('/').map((part) => part.normalize('NFKC'));
  if (parts.some((part) => part.startsWith('.')) && !DOT_PATHS.has(path)) findings.push('name starting with a dot that is not on the list');
  if (parts.some((part) => toolFiles.has(createHash('sha256').update(part.toUpperCase().toLowerCase()).digest('hex')))) findings.push('settings or instruction file of a developer tool');
  return findings;
}

/**
 * What: Tells what is wrong with a workflow file, as [line, reason].
 * Why: An action or a container image is code of others that runs in the
 *   build.
 * Security/quality: No YAML reader, as none is available without a
 *   dependency. Instead every line that holds the word "uses" must have
 *   exactly the one allowed form, so other ways to write it (quotes,
 *   braces, a value on the next line) are findings. Comments are no
 *   exception, since a line starting with "#" can also be part of a longer
 *   text; they must do without that word. Spellings that could hide a key
 *   are findings too (SPELLINGS). Lines are also split where YAML splits them.
 */
export function workflowFindings(text: string, actions: ReadonlySet<string> = ACTIONS): Array<[number, string]> {
  const findings: Array<[number, string]> = [];
  for (const [index, line] of text.split(/\r\n|[\n\r\u0085\u2028\u2029]/u).entries()) {
    if (/\buses\b/iu.test(line) && !actions.has(USES.exec(line)?.[1] ?? '')) findings.push([index + 1, '"uses" is allowed only for the actions on the list (ACTIONS in scripts/check-repo.ts), as "uses: <name>@<commit hash>"']);
    if (/\b(?:container|services)\b["']?\s*:/iu.test(line)) findings.push([index + 1, 'container images are not allowed']);
    for (const [spelling, reason] of SPELLINGS) if (spelling.test(line)) findings.push([index + 1, reason]);
  }
  return findings;
}

/**
 * What: Tells what is wrong with the content of a file, as "path:line: reason".
 * Why: One place for all rules on content, wherever the content comes from.
 * Security/quality: Only the known binary types may hold a NUL byte.
 *   Otherwise a single one would be enough to pass a text file by as
 *   binary, together with all it says. The same goes for bytes that are not
 *   valid UTF-8.
 */
export function contentFindings(file: string, bytes: Buffer, { excluded = EXCLUDED, actions = ACTIONS }: Lists = {}): string[] {
  let text: string;
  try {
    if (bytes.includes(0)) throw new Error('NUL byte');
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return BINARY.test(file) ? [] : [`${file}: neither UTF-8 text nor of a known binary type`];
  }
  const findings: string[] = [];
  for (const [index, line] of text.split('\n').entries()) {
    const where = `${file}:${index + 1}`;
    if (hasExcludedName(line, excluded)) findings.push(`${where}: excluded name`);
    if (INTERNAL.test(line)) findings.push(`${where}: reference to internal planning`);
    if (HOME_PATH.test(line)) findings.push(`${where}: absolute home-directory path`);
    const hidden = INVISIBLE.exec(line)?.[0].codePointAt(0);
    if (file === '.gitattributes' && !/^[ \t\r]*(?:#|$)/u.test(line) && !ATTRIBUTES.has(line.replace(/\r$/u, ''))) findings.push(`${where}: setting that is not on the list (ATTRIBUTES in scripts/check-repo.ts)`);
    if (hidden !== undefined) findings.push(`${where}: invisible character U+${hidden.toString(16).toUpperCase().padStart(4, '0')}`);
  }
  if (file.startsWith('.github/')) for (const [line, reason] of workflowFindings(text, actions)) findings.push(`${file}:${line}: ${reason}`);
  return findings;
}

/** Runs git in a folder and returns its raw output. */
function gitBytes(root: string, args: readonly string[], input = ''): Buffer {
  // Replaced objects are ignored: they would show other content than the
  // commit really has.
  return execFileSync('git', ['--no-replace-objects', ...args], { cwd: root, input, maxBuffer: 512 * 1024 * 1024 });
}

/** Runs git in a folder and returns its output as text. */
function git(root: string, args: readonly string[], input = ''): string {
  return gitBytes(root, args, input).toString('utf8');
}

/** One file to check; without content if it is deleted or not a plain file. */
interface CheckedFile {
  readonly path: string;
  readonly plain: boolean;
  readonly bytes: Buffer | undefined;
}

/** The two kinds of plain file git knows: normal and executable. */
const isPlain = (mode: string | undefined): boolean => mode === '100644' || mode === '100755';

/**
 * What: Reads the files of the working tree: tracked files, and with
 *   `untracked` also files git does not track yet but does not ignore
 *   either.
 * Why: The commit hooks only see a file once it is staged; checking new
 *   files beforehand catches a finding before it enters any commit.
 * Security/quality: Ignored files (build output, dependencies, local
 *   secrets) are never read, because git's own ignore rules decide. Links
 *   are not followed.
 */
function readWorkingTree(root: string, untracked: boolean): CheckedFile[] {
  const modes = new Map<string, string | undefined>();
  for (const entry of git(root, ['ls-files', '--stage', '-z']).split('\0')) if (entry !== '') modes.set(entry.slice(entry.indexOf('\t') + 1), entry.slice(0, 6));
  if (untracked) for (const path of git(root, ['ls-files', '--others', '--exclude-standard', '-z']).split('\0')) if (path !== '') modes.set(path, '100644');
  return [...modes].map(([path, mode]) => {
    const info = lstatSync(join(root, path), { throwIfNoEntry: false });
    const plain = isPlain(mode) && (info === undefined || info.isFile());
    return { path, plain, bytes: plain && info !== undefined ? readFileSync(join(root, path)) : undefined };
  });
}

/**
 * What: Reads all files of one commit from git.
 * Why: A commit from elsewhere can be checked before it is checked out;
 *   opening a folder with harmful settings can be enough to run them.
 * Security/quality: Only reads git's object store; writes nothing and runs
 *   no filter or hook of the commit.
 */
function readCommit(root: string, commit: string): CheckedFile[] {
  const entries = git(root, ['ls-tree', '-r', '-z', '--full-tree', commit]).split('\0').filter((e) => e !== '').map((entry) => {
    const [mode, , id = ''] = entry.slice(0, entry.indexOf('\t')).split(' ');
    return { path: entry.slice(entry.indexOf('\t') + 1), plain: isPlain(mode), id };
  });
  const output = gitBytes(root, ['cat-file', '--batch'], entries.filter((e) => e.plain).map((e) => `${e.id}\n`).join(''));
  let at = 0;
  return entries.map(({ path, plain, id }) => {
    if (!plain) return { path, plain, bytes: undefined };
    const headEnd = output.indexOf(10, at);
    const [found, type, size] = output.toString('utf8', at, headEnd).split(' ');
    if (found !== id || type !== 'blob') throw new Error(`git gave no content for ${path}`);
    at = headEnd + 1 + Number(size) + 1;
    return { path, plain, bytes: output.subarray(headEnd + 1, at - 1) };
  });
}

/**
 * What: Lists every file name the commits of a range touched, with the
 *   first commit found for it.
 * Why: A file that is added and removed again one commit later is gone
 *   from the last state but still reaches everyone who opens that commit.
 * Security/quality: Merge commits are compared with each parent, so a file
 *   that only the merge itself brought in is seen as well. A clone without
 *   its full history is refused, as the check would pass over the rest.
 */
function namesInHistory(root: string, range: string): Map<string, string> {
  if (git(root, ['rev-parse', '--is-shallow-repository']).trim() !== 'false') throw new Error('The history is incomplete (shallow clone); fetch all of it first.');
  const names = new Map<string, string>();
  const commits = git(root, ['rev-list', range, '--']);
  let commit = '';
  for (const entry of git(root, ['diff-tree', '--stdin', '-r', '-m', '--root', '--no-renames', '--name-only', '-z'], commits).split('\0')) {
    if (/^[0-9a-f]{40,64}$/u.test(entry)) commit = entry;
    else if (entry !== '' && !names.has(entry)) names.set(entry, commit);
  }
  return names;
}

/** What to check: the working tree, or one commit; and which part of the history. */
export interface CheckOptions extends Lists {
  readonly root: string;
  readonly untracked?: boolean;
  readonly commit?: string | undefined;
  readonly range?: string | undefined;
}

/**
 * What: Runs all checks and returns the findings, one line each.
 * Why: Shared by the command and the tests.
 * Security/quality: Anything git cannot answer throws, so an unfinished
 *   check never looks like a clean one.
 */
export function checkRepository({ root, untracked = false, commit, range, ...lists }: CheckOptions): string[] {
  const resolved = commit === undefined ? undefined : git(root, ['rev-parse', '--verify', '--end-of-options', `${commit}^{commit}`]).trim();
  const files = resolved === undefined ? readWorkingTree(root, untracked) : readCommit(root, resolved);
  const findings: string[] = [];
  const today = new Set<string>();
  for (const { path, plain, bytes } of files) {
    today.add(path);
    for (const reason of nameFindings(path, lists)) findings.push(`${path}: ${reason}`);
    if (!plain) findings.push(`${path}: link or other repository instead of a plain file`);
    if (bytes !== undefined) findings.push(...contentFindings(path, bytes, lists));
  }
  const history = range ?? resolved ?? 'HEAD';
  for (const [file, id] of namesInHistory(root, history)) {
    if (!today.has(file)) for (const reason of nameFindings(file, lists)) findings.push(`commit ${id.slice(0, 7)}: ${file}: ${reason}`);
  }
  // A finding in a message that is already on main cannot be taken out of the
  // history. The way on is a pull request that excepts that one commit here,
  // by its full hash and in plain sight.
  for (const entry of git(root, ['log', '-z', '--format=%H%n%B', history, '--']).split('\0')) {
    const hash = entry.slice(0, entry.indexOf('\n'));
    const message = entry.slice(hash.length + 1);
    if (INVISIBLE.test(message)) findings.push(`commit ${hash.slice(0, 7)}: invisible character in the message`);
    if (hasExcludedName(message, lists.excluded)) findings.push(`commit ${hash.slice(0, 7)}: excluded name in the message`);
    if (TRAILER.test(message)) findings.push(`commit ${hash.slice(0, 7)}: co-author or generator line in the message`);
  }
  return findings;
}

/**
 * What: Reads the arguments, runs the checks and prints the findings.
 * Why: Entry point for continuous integration and for local use.
 * Security/quality: Arguments: `--untracked` or `--commit <commit>`, and an
 *   optional commit range (default: all commits up to HEAD or up to the
 *   given commit). Unknown flags stop the check instead of being taken for
 *   a range. Control characters in names are not printed raw, so a file
 *   name cannot rewrite the output.
 */
function main(): void {
  const args = process.argv.slice(2);
  const untracked = args.includes('--untracked');
  const at = args.indexOf('--commit');
  const commit = at === -1 ? undefined : args[at + 1];
  const rest = args.filter((a, i) => a !== '--untracked' && (at === -1 || (i !== at && i !== at + 1)));
  if (rest.length > 1 || rest.some((a) => a.startsWith('-')) || (at !== -1 && (untracked || commit === undefined || commit.startsWith('-')))) {
    console.error(`Usage: check-repo.ts [--untracked | --commit <commit>] [commit-range] (got: ${args.join(' ')})`);
    process.exitCode = 2;
    return;
  }
  const findings = checkRepository({ root: fileURLToPath(new URL('..', import.meta.url)), untracked, commit, range: rest[0] });
  for (const f of findings) console.error(f.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, (c) => `\\u{${c.codePointAt(0)?.toString(16)}}`));
  console.log(findings.length === 0 ? 'Repository check passed.' : `${findings.length} finding(s).`);
  process.exitCode = findings.length === 0 ? 0 : 1;
}

// Early versions of Node 24 do not know this value. The script would then end
// without any check, but with the code for "all is well".
if (import.meta.main === undefined) throw new Error('This check needs Node 24.2 or later.');
if (import.meta.main) main();
