/**
 * What: Reads the command-line options.
 * Why: Kept apart from the run so option handling can be tested without a
 *   browser.
 * Security/quality: Uses Node's strict option parser: unknown options are an
 *   error instead of being ignored. The time limit is range-checked.
 */
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { localeFromTag, parseRating, parseTlp, type Locale, type Rating, type TlpLabel } from '@print-to-pdf/core';

/** Parsed options of one run. */
export interface CliOptions {
  readonly input?: string;
  readonly timeoutSeconds: number;
  readonly locale: Locale;
  readonly chromePath?: string;
  /** Absolute output folder. */
  readonly outDir: string;
  /** Block adverts and trackers with filter lists (default true). */
  readonly adblock: boolean;
  /** TLP label for all captures of the run (default TLP:CLEAR). */
  readonly tlp: TlpLabel;
  /** Admiralty Code rating given by the user, if any. */
  readonly rating?: Rating;
  /** How to reach the PDF/A validator (default "auto"). */
  readonly pdfaCheck: PdfaCheck;
  /** "index": rebuild index.jsonl of the output folder instead of saving pages. */
  readonly command: 'save' | 'index';
  readonly help: boolean;
  readonly version: boolean;
}

/** Ways to reach veraPDF; "off" skips the check. */
export type PdfaCheck = 'auto' | 'local' | 'docker' | 'podman' | 'off';
const PDFA_CHECKS: readonly PdfaCheck[] = ['auto', 'local', 'docker', 'podman', 'off'];

/** A value given for an option that is not allowed; `option` names it. */
export class OptionError extends Error {
  readonly option: 'tlp' | 'rating' | 'pdfa-check';
  constructor(option: 'tlp' | 'rating' | 'pdfa-check') {
    super(option);
    this.name = 'OptionError';
    this.option = option;
  }
}

/** Environment variable that sets the output folder. */
export const OUT_DIR_ENV = 'PRINT_TO_PDF_OUT';

/**
 * What: Turns a folder given by the user into an absolute path; "~" at the
 *   start means the home folder.
 * Why: Shells do not expand "~" inside quotes or environment variables.
 * Security/quality: Relative paths are resolved against the current folder,
 *   so the result is always absolute and unambiguous.
 */
export function resolveOutDir(value: string, cwd: string, home = homedir()): string {
  const expanded = value === '~' ? home : value.startsWith('~/') ? join(home, value.slice(2)) : value;
  return isAbsolute(expanded) ? resolve(expanded) : resolve(cwd, expanded);
}

/**
 * What: Parses argv (without node and script path) and the environment.
 * Why: The language comes from --lang, else from LC_ALL, LC_MESSAGES or LANG,
 *   as usual on the command line. The output folder comes from --out, else
 *   from PRINT_TO_PDF_OUT, else it is ~/Downloads.
 * Security/quality: Throws a RangeError for a bad time limit and a TypeError
 *   from the parser for unknown options; the caller prints usage help.
 */
export function readOptions(argv: readonly string[], env: NodeJS.ProcessEnv, cwd = process.cwd()): CliOptions {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    strict: true,
    options: {
      timeout: { type: 'string' },
      lang: { type: 'string' },
      chrome: { type: 'string' },
      out: { type: 'string', short: 'o' },
      'no-adblock': { type: 'boolean', default: false },
      tlp: { type: 'string' },
      rating: { type: 'string' },
      'pdfa-check': { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
      version: { type: 'boolean', short: 'v', default: false },
    },
  });
  const locale = localeFromTag(values.lang ?? env['LC_ALL'] ?? env['LC_MESSAGES'] ?? env['LANG']);
  const timeoutSeconds = values.timeout === undefined ? 60 : Number(values.timeout);
  if (!Number.isFinite(timeoutSeconds) || timeoutSeconds < 5 || timeoutSeconds > 600) {
    throw new RangeError('timeout');
  }
  const tlp = values.tlp === undefined ? 'TLP:CLEAR' : parseTlp(values.tlp);
  if (tlp === undefined) throw new OptionError('tlp');
  const rating = values.rating === undefined ? undefined : parseRating(values.rating);
  if (values.rating !== undefined && rating === undefined) throw new OptionError('rating');
  const pdfaCheck = (values['pdfa-check'] ?? 'auto').toLowerCase() as PdfaCheck;
  if (!PDFA_CHECKS.includes(pdfaCheck)) throw new OptionError('pdfa-check');
  const command = positionals[0] === 'index' ? 'index' : 'save';
  const input = command === 'index' ? positionals[1] : positionals[0];
  const outValue = values.out ?? env[OUT_DIR_ENV];
  const outDir = outValue === undefined || outValue.trim() === '' ? join(homedir(), 'Downloads') : resolveOutDir(outValue.trim(), cwd);
  return {
    outDir,
    adblock: values['no-adblock'] !== true,
    tlp,
    pdfaCheck,
    ...(rating === undefined ? {} : { rating }),
    command,
    ...(input === undefined ? {} : { input }),
    ...(values.chrome === undefined ? {} : { chromePath: values.chrome }),
    timeoutSeconds,
    locale,
    help: values.help === true,
    version: values.version === true,
  };
}
