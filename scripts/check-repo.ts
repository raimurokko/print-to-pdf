/**
 * What: Checks the repository the way the local commit hooks do, so the
 *   same rules also hold for every push and pull request: no references to
 *   private planning documents, no absolute home-directory paths, no
 *   co-author or generator lines in commit messages, and none of a small
 *   set of excluded names anywhere (file contents, file names, commit
 *   messages).
 * Why: Local hooks can be skipped or missing on another computer; a check
 *   in continuous integration cannot.
 * Security/quality: The excluded names are not written here; only their
 *   SHA-256 fingerprints are, and every lower-cased run of letters in the
 *   checked text is compared against them (whole words and parts of words
 *   of the same length). By default only files tracked by git are read;
 *   with --untracked, new files that git does not ignore are read as well,
 *   so a file can be checked before it is first added. Binary files are
 *   skipped. Exit code 1 on any finding, with file and line.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

/** SHA-256 fingerprints of excluded names, by length of the name. */
const EXCLUDED: ReadonlyMap<number, ReadonlySet<string>> = new Map([
  [6, new Set(['c857d09db23e6822e3600bc06ad8d58f92ed62bc8efd81c753f77048662cb97d'])],
  [9, new Set(['c70eca6b0f88f44d81a41311647e50fda1ac454ec04ffd442b0eb4743a993131'])],
]);
const INTERNAL = /(^|[^A-Za-z0-9])ADR-?[0-9]{4}([^0-9]|$)|[Pp]hase ?[0-9]/u;
const HOME_PATH = /\/Users\/[^/ ]+\/|\/home\/[^/ ]+\//u;
const TRAILER = /^(co-authored-by|generated[- ]with)\b/imu;

/**
 * What: Tells whether a text contains one of the excluded names.
 * Why: See the module comment.
 * Security/quality: Every substring of the right length inside each run of
 *   letters is hashed, so the check also finds names inside longer words,
 *   like the hooks' substring search.
 */
export function hasExcludedName(text: string): boolean {
  for (const run of text.toLowerCase().match(/[a-z]+/gu) ?? []) {
    for (const [length, hashes] of EXCLUDED) {
      for (let i = 0; i + length <= run.length; i += 1) {
        if (hashes.has(createHash('sha256').update(run.slice(i, i + length)).digest('hex'))) return true;
      }
    }
  }
  return false;
}

/** Runs git and returns its output. */
function git(args: readonly string[]): string {
  return execFileSync('git', [...args], { cwd: root, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
}

/**
 * What: Lists the files to check: tracked files, and with `untracked` also
 *   files git does not track yet but does not ignore either.
 * Why: The commit hooks only see a file once it is staged; checking new
 *   files beforehand catches a finding before it enters any commit.
 * Security/quality: Ignored files (build output, dependencies, local
 *   secrets) are never read, because git's own ignore rules decide.
 */
export function filesToCheck(untracked: boolean): string[] {
  const args = untracked ? ['ls-files', '-z', '--cached', '--others', '--exclude-standard'] : ['ls-files', '-z'];
  return [...new Set(git(args).split('\0').filter((f) => f !== ''))];
}

/**
 * What: Checks the files and the commit messages of a range.
 * Why: Entry point for continuous integration and for local use.
 * Security/quality: Arguments: an optional `--untracked` flag and an
 *   optional commit range (default: all commits reachable from HEAD).
 *   Unknown flags stop the check instead of being taken for a range.
 *   Files are read as UTF-8, binary files skipped; a listed file that has
 *   been deleted from the working tree is skipped too.
 */
function main(): void {
  const args = process.argv.slice(2);
  const untracked = args.includes('--untracked');
  const rest = args.filter((a) => a !== '--untracked');
  const unknown = rest.find((a) => a.startsWith('-'));
  if (unknown !== undefined || rest.length > 1) {
    console.error(`Usage: check-repo.ts [--untracked] [commit-range] (got: ${args.join(' ')})`);
    process.exitCode = 2;
    return;
  }
  const findings: string[] = [];
  for (const file of filesToCheck(untracked)) {
    if (hasExcludedName(file)) findings.push(`${file}: excluded name in the file name`);
    if (!existsSync(join(root, file))) continue;
    const bytes = readFileSync(join(root, file));
    if (bytes.includes(0)) continue;
    const lines = bytes.toString('utf8').split('\n');
    for (const [index, line] of lines.entries()) {
      const where = `${file}:${index + 1}`;
      if (hasExcludedName(line)) findings.push(`${where}: excluded name`);
      if (INTERNAL.test(line)) findings.push(`${where}: reference to internal planning`);
      if (HOME_PATH.test(line)) findings.push(`${where}: absolute home-directory path`);
    }
  }
  const range = rest[0] ?? 'HEAD';
  for (const entry of git(['log', '--format=%H%x00%B%x01', range]).split('\x01')) {
    const [hash, message] = entry.trim().split('\0');
    if (hash === undefined || message === undefined) continue;
    if (hasExcludedName(message)) findings.push(`commit ${hash.slice(0, 7)}: excluded name in the message`);
    if (TRAILER.test(message)) findings.push(`commit ${hash.slice(0, 7)}: co-author or generator line in the message`);
  }
  for (const f of findings) console.error(f);
  console.log(findings.length === 0 ? 'Repository check passed.' : `${findings.length} finding(s).`);
  process.exitCode = findings.length === 0 ? 0 : 1;
}

if (import.meta.main) main();
