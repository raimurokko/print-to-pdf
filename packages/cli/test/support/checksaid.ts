/**
 * What: Runs the command line in German or English, for people or as JSON,
 *   and looks for whole texts in what it said.
 * Why: What "case check" finds only helps if the user is told. Several test
 *   files ask for the same: the exact text, once, in both languages, and the
 *   same facts in the JSON output.
 * Security/quality: No network and no device key; the settings folder is new
 *   for each run unless a test names one. Every output is searched for the
 *   values of the key shares made here.
 */
import assert from 'node:assert/strict';
import type { RunHooks } from '../../src/run.ts';
import { assertNoShareValue } from './keyshares.ts';
import { newPath, OTHER_SP, PP, SP } from './signing.ts';

const { run } = await import('../../src/run.ts');

export type Lang = 'de' | 'en';
export const LANGS: readonly Lang[] = ['de', 'en'];

/** What a command answered: its exit code, its two outputs, and both together. */
export interface Said {
  readonly code: number;
  readonly out: string;
  readonly err: string;
  readonly text: string;
}

/** How a command is run. */
export interface How {
  readonly lang?: Lang;
  readonly json?: boolean;
  readonly env?: NodeJS.ProcessEnv;
  readonly hooks?: RunHooks;
}

/**
 * What: Runs a command and gives everything it said.
 * Why: Users meet the commands, not the functions behind them.
 * Security/quality: See the module comment.
 */
export async function said(args: readonly string[], how: How = {}): Promise<Said> {
  const out: string[] = [];
  const err: string[] = [];
  const env = { ...process.env, PRINT_TO_PDF_CONFIG_DIR: newPath('settings'), SP, OTHER_SP, PP, ...how.env };
  const code = await run(
    [...args, '--lang', how.lang ?? 'en', '--no-timestamp', '--no-trusted-list', '--no-device', ...(how.json === true ? ['--json'] : [])],
    env,
    { out: (t) => void out.push(t), err: (t) => void err.push(t) },
    how.hooks,
  );
  const made = { code, out: out.join('\n'), err: err.join('\n'), text: [...out, ...err].join('\n') };
  assertNoShareValue(made.text);
  return made;
}

/**
 * What: Runs "case check" with JSON output and gives its one event.
 * Why: Programs read this instead of the text.
 * Security/quality: Every line must be JSON, and there must be exactly one
 *   event of the check, so a second one cannot contradict it unseen.
 */
export async function checkEvent(dir: string, how: How = {}): Promise<{ readonly code: number; readonly event: Readonly<Record<string, unknown>> }> {
  const r = await said(['case', 'check', dir], { ...how, json: true });
  const events = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as Record<string, unknown>);
  const found = events.filter((e) => e['event'] === 'case' && e['action'] === 'check');
  assert.equal(found.length, 1, `one event of the check: ${r.text}`);
  return { code: r.code, event: found[0] as Record<string, unknown> };
}

/** A value as it comes out of JSON; undefined stays undefined. */
export const asJson = (value: unknown): unknown => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)));

/** The words that say that a case is whole, at the beginning of a line. */
export const PASSED = /^\s*OK\b/mu;

/** A text on one line. */
const oneLine = (text: string): string => text.replace(/\s+/gu, ' ');
/** A text on one line, without the marks that may stand around a command or a file name. */
const bare = (text: string): string => oneLine(text).replace(/[`'"‘’‚“”„]/gu, '');

/**
 * What: How often a text occurs, whatever the line breaks.
 * Why: A finding said twice reads like two findings.
 * Security/quality: Every other character must be the same.
 */
export const times = (text: string, want: string): number => oneLine(text).split(want).length - 1;

/**
 * What: Looks for an advice whose word for a kind of event, "(KIND)", is
 *   left open, and gives these words, one per occurrence.
 * Why: The advice is fixed, the words for the kinds are not. The marks
 *   around commands and file names may differ, too.
 * Security/quality: Everything else must be the same to the letter.
 */
export function advice(text: string, want: string): string[] {
  const source = bare(want).replace(/[\\^$.*+?()[\]{}|]/gu, '\\$&').replace('\\(KIND\\)', '\\(([^()]*)\\)');
  return [...bare(text).matchAll(new RegExp(source, 'gu'))].map((m) => m[1] ?? '');
}

/**
 * What: Fails if a text holds a character that can steer a terminal or turn
 *   the writing direction.
 * Why: Names and kinds come from whoever made the folder.
 * Security/quality: Line breaks and tabs are the tool's own.
 */
export function assertPlain(text: string, why: string): void {
  const bad = /[^\P{Cc}\n\t]|[\u200e\u200f\u2028-\u202e\u2066-\u2069]/u.exec(text)?.[0];
  assert.equal(bad === undefined ? undefined : `U+${bad.codePointAt(0)?.toString(16)}`, undefined, why);
}
