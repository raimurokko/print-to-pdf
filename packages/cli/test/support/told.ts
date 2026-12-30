/**
 * What: Runs a command line in this process and gives back everything it
 *   says: the exit code, the readable text and the JSON events.
 * Why: Several tests compare the text with the events of the very same run.
 *   The tool is loaded only with the first run, so a test file can put its
 *   libraries in place first (see testlibs.ts).
 * Security/quality: No network and no device key. The settings folder is
 *   named in every call and is never the user's own. The whole output is
 *   searched for the values of the key shares the tests made.
 */
import './ownhome.ts';
import type { RunHooks } from '../../src/run.ts';
import { assertNoShareValue } from './keyshares.ts';

export type Lang = 'de' | 'en';
export const LANGS: readonly Lang[] = ['de', 'en'];

/** One JSON event of a run. */
export type Event = Readonly<Record<string, unknown>>;

/** What a run said and how it ended. */
export interface Told {
  readonly code: number;
  /** The readable messages, one after the other. */
  readonly text: string;
  readonly events: readonly Event[];
}

/**
 * What: Runs a command with JSON output; readable messages then go to the
 *   error output, so both can be told apart.
 * Why: See the module comment.
 * Security/quality: "settings" is the settings folder of this run alone;
 *   "hooks" reach the tool only through run()'s last argument.
 */
export async function command(args: readonly string[], settings: string, options: { readonly lang?: Lang; readonly env?: Readonly<Record<string, string>>; readonly hooks?: RunHooks } = {}): Promise<Told> {
  const { run } = await import('../../src/run.ts');
  const [out, err]: [string[], string[]] = [[], []];
  const env = { ...process.env, ...options.env, PRINT_TO_PDF_CONFIG_DIR: settings };
  const code = await run([...args, '--json', '--lang', options.lang ?? 'en', '--no-timestamp', '--no-trusted-list', '--no-device'], env, { out: (t) => void out.push(t), err: (t) => void err.push(t) }, options.hooks);
  assertNoShareValue([out, err].flat().join('\n'));
  return { code, text: err.join('\n'), events: out.map((line) => JSON.parse(line) as Event) };
}
