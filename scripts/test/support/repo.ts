/**
 * What: Makes small git repositories for the tests of the check scripts.
 * Why: Odd file names, merge commits and deleted files are easier to write
 *   straight into git than to create on disk, and some of them cannot exist
 *   on every file system.
 * Security/quality: Works only in a new temporary folder, with an identity
 *   made up for the test and without the settings of the computer it runs
 *   on.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** One commit: files to add (path to content) or to delete, and its parents. */
export interface TestCommit {
  readonly add?: Readonly<Record<string, string | Buffer>>;
  readonly remove?: readonly string[];
  readonly message?: string;
  /** Numbers of earlier commits; default is the one before. */
  readonly parents?: readonly number[];
}

/**
 * What: A file name as git's import wants it, in quotes.
 * Why: Names with blanks need them.
 * Security/quality: Not for control characters: Git for Windows refuses such
 *   names, so no test may use them.
 */
function quoted(path: string): string {
  return JSON.stringify(path);
}

/** The settings of the user and of the computer must not change a test. */
export function gitEnv(dir: string): NodeJS.ProcessEnv {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_')));
  return { ...env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: join(dir, '.git', 'no-settings') };
}

/**
 * What: Creates a repository with the given commits and returns its folder.
 *   The index holds the last commit; no file is written to the folder.
 * Why: See the module comment.
 * Security/quality: The folder is removed by the caller's `after` hook.
 */
export function makeRepo(after: (cleanUp: () => void) => void, commits: readonly TestCommit[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'repo-check-'));
  after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5 }));
  const git = (args: readonly string[], input: Buffer | string = ''): void => {
    execFileSync('git', [...args], { cwd: dir, env: gitEnv(dir), input, stdio: ['pipe', 'ignore', 'pipe'] });
  };
  git(['init', '--quiet', '--initial-branch=main']);
  const stream: Buffer[] = [];
  const data = (content: string | Buffer): void => {
    const bytes = Buffer.from(content);
    stream.push(Buffer.from(`data ${bytes.length}\n`), bytes, Buffer.from('\n'));
  };
  for (const [index, commit] of commits.entries()) {
    stream.push(Buffer.from(`commit refs/heads/main\nmark :${index + 1}\ncommitter Test <test@example.org> ${1_700_000_000 + index} +0000\n`));
    data(commit.message ?? `Change ${index}`);
    const parents = commit.parents ?? (index === 0 ? [] : [index - 1]);
    for (const [n, parent] of parents.entries()) stream.push(Buffer.from(`${n === 0 ? 'from' : 'merge'} :${parent + 1}\n`));
    for (const path of commit.remove ?? []) stream.push(Buffer.from(`D ${quoted(path)}\n`));
    for (const [path, content] of Object.entries(commit.add ?? {})) {
      stream.push(Buffer.from(`M 100644 inline ${quoted(path)}\n`));
      data(content);
    }
  }
  git(['fast-import', '--quiet', '--force'], Buffer.concat(stream));
  git(['read-tree', 'HEAD']);
  return dir;
}

/** Runs git in a test repository and returns its output. */
export function gitIn(dir: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd: dir, env: gitEnv(dir), encoding: 'utf8' }).trim();
}

/** Writes a file into a test repository without adding it. */
export function put(dir: string, path: string, content: string | Buffer): void {
  writeFileSync(join(dir, path), content);
}
