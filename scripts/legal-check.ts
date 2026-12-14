/**
 * What: Checks the legal framework profiles in legal-frameworks/:
 *   - every file reads as a bundled profile, is named after its id, and the
 *     set of files matches the list in the code;
 *   - the last check is not older than the profile's own interval, and the
 *     check covered everything (status "confirmed");
 *   - unless "--offline" is given: every official source address still
 *     answers (and where it now redirects to). A source marked
 *     "browserOnly" (the site refuses programs) whose connection is refused
 *     gives a note to open it in a browser instead of a fault (an HTTP
 *     error such as 404 stays a fault), so the monthly run
 *     stays meaningful; if it does answer, that is reported too, so the mark
 *     can be removed.
 * Why: Laws change, and with many laws in many places no one can follow
 *   them all. This makes upkeep a routine with a date: a profile that has
 *   grown old or whose source moved is reported before people rely on it.
 * Security/quality: Only the source addresses named in the profiles are
 *   contacted, with a plain GET and no personal data. The script never
 *   writes: a new check date means a person has read the official text and
 *   compared the hints, which no script can do. "--offline" makes no
 *   network requests at all (for release checks without network). Exit
 *   code 1 if anything needs attention.
 */
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BUNDLED_LEGAL_FRAMEWORKS, legalFrameworkProblems, parseLegalFramework, type LegalFramework } from '../packages/core/src/index.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const FOLDER = join(root, 'legal-frameworks');
const OFFLINE = process.argv.includes('--offline');

/**
 * What: Asks one source address and tells whether it answers.
 * Why: Official sites move texts; a dead source makes a profile useless.
 * Security/quality: Time limit, redirects followed and reported; any
 *   2xx answer counts as reachable (some sites answer 202 to programs and
 *   show the text only in a browser, so the text itself is not checked).
 */
async function reach(url: string): Promise<string | undefined> {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(60_000), redirect: 'follow', headers: { 'user-agent': 'print-to-pdf-legal-check (+https://github.com/raimurokko/print-to-pdf)' } });
    await response.body?.cancel();
    if (!response.ok) return `HTTP ${response.status}`;
    return response.url !== url ? `moved to ${response.url}` : undefined;
  } catch (error) {
    // fetch hides the reason (reset, refused, certificate) in "cause".
    const cause = (error as { cause?: { code?: string; message?: string } }).cause;
    return `${cause?.code ?? cause?.message ?? (error as Error).message} (some official sites refuse programs: open the address in a browser)`;
  }
}

/**
 * What: Runs all checks and prints a report.
 * Why: One command for the monthly and pre-release routine.
 * Security/quality: A broken file never stops the check of the others.
 */
async function main(): Promise<void> {
  const now = new Date();
  let problems = 0;
  const files = (await readdir(FOLDER)).filter((f) => f.endsWith('.json')).sort();
  const expected = [...BUNDLED_LEGAL_FRAMEWORKS].map((id) => `${id}.json`).sort();
  for (const missing of expected.filter((f) => !files.includes(f))) {
    console.log(`LOOK ${missing}\n  ! file missing`);
    problems += 1;
  }
  for (const file of files) {
    const lines: string[] = [];
    const notes: string[] = [];
    let profile: LegalFramework | undefined;
    try {
      profile = parseLegalFramework(JSON.parse(await readFile(join(FOLDER, file), 'utf8')), { bundled: true });
      if (`${profile.id}.json` !== file) lines.push(`  ! file name does not match id "${profile.id}"`);
    } catch (error) {
      lines.push(`  ! ${(error as Error).message}`);
    }
    if (profile !== undefined) {
      for (const p of legalFrameworkProblems(profile, now)) lines.push(`  ! ${p}`);
      if (!OFFLINE) {
        for (const source of profile.sources) {
          const result = await reach(source.url);
          // The mark only excuses a refused connection; an HTTP answer such
          // as 404 means the text has moved and stays a fault.
          if (source.browserOnly === true && (result === undefined || !result.startsWith('HTTP '))) {
            notes.push(result === undefined
              ? `  i ${source.url}: answers programs again; the "browserOnly" mark may be removed`
              : `  i ${source.url}: refuses programs as expected (${result.replace(/ \(some official sites.*$/u, '')}); open it in a browser now and then`);
          } else if (result !== undefined) {
            lines.push(`  ! ${source.url}: ${result}`);
          }
        }
      }
    }
    console.log(`${lines.length === 0 ? 'OK  ' : 'LOOK'} ${file}${profile === undefined ? '' : ` (checked ${profile.checkedAt})`}`);
    for (const line of [...lines, ...notes]) console.log(line);
    if (lines.length > 0) problems += 1;
  }
  console.log(`\n${problems === 0 ? 'All legal framework profiles fine.' : `${problems} profile(s) need attention: read the official text, compare the hints, then set checkedAt and checkStatus by hand.`}${OFFLINE ? ' (offline: sources not asked)' : ''}`);
  process.exitCode = problems === 0 ? 0 : 1;
}

if (import.meta.main) await main();
